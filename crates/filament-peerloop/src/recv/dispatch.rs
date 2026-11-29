//! The receive dispatch: the one production event loop.
//!
//! This file is the moved body of the CLI's former `recv_run`. It is library
//! code now: the event match, the link/transfer state machine, consent,
//! completion, reconnect and cleanup are all owned here. The CLI adapter
//! (`cli/src/recv_cmd.rs`) resolves process policy, installs signals, builds a
//! [`RecvPorts`], starts the engine and maps the outcome to an exit code.
//!
//! The rule is the crate's rule: the loop never calls the CLI. Machine facts
//! arrive through [`HostServices`](crate::host::HostServices), terminal state
//! through [`Presentation`](crate::present::Presentation), lines through
//! [`LogSink`](crate::host::LogSink), and the remaining host-bound sectors
//! through the narrow traits in [`crate::recv::ports`].

use crate::adoption::AdoptSource;
use crate::conn::{
    CodeAuthorityCache, CodeContinuation, Conn, DigestSurface, Presence, Promotion, Rung,
};
use crate::consent::REQUEST_WITHDRAWN;
use crate::control::{Req, ReqKind};
use crate::daemon_ctl::sshd_listening;
use crate::driver::DriverOutcome;
use crate::host::{CapGate, HostServices, Level, LogSink, StorageFailure, Tone};
use crate::l2::{self, Mux};
use crate::limits::MAX_ATTEMPTS;
#[cfg(feature = "mesh")]
use crate::mesh::{
    accept_advertised, advertised_prefixes, l3_mode_word, sanitize_host, L3Mode, L3Status,
    RouteAcceptance, RoutePolicy, IFNAME,
};
use crate::present::{Ask, Presentation};
use crate::recv::ceremony::{Ceremony, Inbound as PakeInbound};
use crate::recv::fleet_bind;
use crate::recv::identity::ExposeRecord;
use crate::recv::ports::{CertRenewal, RecvDaemon, RecvPorts, RecvServers};
use crate::recv::report::{RecvReport, RefusalClass};
use crate::recv::signaling_health;
use crate::recv::MeshTunnel;
use crate::recv::{IncomingFile, PartMeta, StdoutSink, WriteFailure};
use crate::refusal::Code as RefusalCode;
use crate::secret::fresh_secret;
use crate::session::Session;
use crate::shell::ShellHost;
use crate::shell_gate::PeerAuthz;
use crate::shell_gate::ShellPolicy;
use crate::{refusal, test_hooks};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use filament_cap::capability as cap;
#[cfg(feature = "fleet")]
use filament_fleet as fleet;
use filament_id as identity;
#[cfg(feature = "mesh")]
use filament_overlay::Announce;
#[cfg(feature = "mesh")]
use filament_overlay::{b64, unb64};
use filament_pair as pake;
use filament_proto as protocol;
use filament_signal::Client as SignalClient;
use filament_transfer::{chunk_fits_offer, MAX_RECV_RANGES};
use filament_transport::direct;
use filament_transport::net::{self, Ev, Transport};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use filament_transport::clock::Instant;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::sync::oneshot;

/// What `-o -` says when it cannot get its own handle on fd 1. Names the
/// descriptor (there is no path) and the way out.
#[cfg(unix)]
const STDOUT_DUP_FAILED: &str = "-o -: could not get a handle on stdout (fd 1) to write the \
     file to; run with stdout open for writing, or use --dir DIR to save it instead";

/// How long the event loop waits, after writing a delivery-ack, for the peer to
/// acknowledge it at the transport. Short on purpose: the ack is already queued
/// and is delivered without this wait; it only lets a live peer take it before
/// the loop moves on, and a peer that will never acknowledge must not hold the
/// receiver (and its exit) hostage.
/// Dev-debug lines, exactly the CLI's old gate: stripped unless `debug-logs`.
macro_rules! dlog {
    ($($arg:tt)*) => {
        #[cfg(feature = "debug-logs")]
        eprintln!($($arg)*);
    };
}

const ACK_FLUSH_BUDGET: Duration = Duration::from_secs(2);

/// Whole-file verify failures before the transfer fails clearly (P4/GAP-5).
pub const MAX_VERIFY_FAILS: u32 = 3;
/// How long a proven-identity challenge is held before re-issuing.
pub const PROVEN_CHALLENGE_DEADLINE: Duration = Duration::from_secs(3);

/// The `caps` message to re-send on live links when what this machine serves
/// changed (a grant, or the revoke of the last shell grant), else None. Pure.
fn caps_reannounce(was_serving_shell: bool, serving_shell: bool) -> Option<Value> {
    (was_serving_shell != serving_shell).then(|| json!({ "type": "caps", "shell": serving_shell }))
}

/// A shell-class open parked while its link's possession proof is in flight
/// (settle-then-evaluate). The link is identified by pid AND the device key
/// known at park time: only a proof for the same identity on the same link
/// releases it, so a re-keyed peer or another link's proof denies instead.
/// Re-drive calls the same handler the live path uses, which re-gathers
/// everything fresh -- a revoke during the hold therefore denies.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParkKind {
    Exec,
    Pty,
    SshSign,
    Forward,
    /// A `sync-open`: transfer-class, so the durable-deny check below reads
    /// the transfer capability, not shell.
    Sync,
}

impl ParkKind {
    /// The capability an explicit per-device deny would name for this kind.
    pub(crate) fn denied_cap(self) -> &'static str {
        match self {
            ParkKind::Sync => cap::CAP_TRANSFER,
            _ => "shell",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParkedOpen {
    pub pid: String,
    pub device_pub: [u8; 32],
    /// Link generation at park time (Conn::next_gen, bumped on every
    /// reconnect/repair). Release requires equality: a proof on a later
    /// link, or a binding carried over across a transport swap, denies
    /// instead of releasing into a stale transport.
    pub generation: u32,
    pub kind: ParkKind,
    pub v: Value,
    pub sid: u32,
    pub deadline: Instant,
    pub settle_ms: u64,
}

/// Pure budget check, unit-tested: at most 2 parked opens per link and 32
/// per daemon, so parking can never become a DoS surface. Counts CURRENTLY
/// parked opens.
pub fn park_budget_ok(per_link: usize, total: usize) -> bool {
    per_link < 2 && total < 32
}

/// What the settle sweep does with one parked open, as a PURE decision over
/// the live link state -- so every arm (fire, and the three ways a hold goes
/// stale) is unit-testable without a Conn or a clock.
pub(crate) enum SweepArm {
    /// Still waiting, deadline not reached.
    Keep,
    /// Same link generation, same device key, now Proven: re-drive.
    Fire,
    /// A different device key on the link: the peer re-keyed.
    IdentityChanged,
    /// Same key, newer link generation: the transport was swapped.
    Replaced,
    /// No link at all.
    Dropped,
    /// The settle bound passed.
    Expired,
}

pub fn sweep_arm(
    device_pub: [u8; 32],
    generation: u32,
    live: Option<(cap::BindingStrength, Option<[u8; 32]>, u32)>,
    now: Instant,
    deadline: Instant,
) -> SweepArm {
    use cap::BindingStrength;
    match live {
        Some((BindingStrength::Proven, Some(pub_), link_gen))
            if pub_ == device_pub && link_gen == generation =>
        {
            SweepArm::Fire
        }
        Some((_, Some(pub_), _)) if pub_ != device_pub => SweepArm::IdentityChanged,
        Some((_, _, link_gen)) if link_gen != generation => SweepArm::Replaced,
        None => SweepArm::Dropped,
        _ if now >= deadline => SweepArm::Expired,
        _ => SweepArm::Keep,
    }
}

/// A dispatch failure that carries the host's exit class without naming a
/// process exit code. The CLI adapter maps these onto its own taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchFailureKind {
    Usage,
    Unreachable,
}

#[derive(Debug)]
pub struct DispatchFailure {
    pub kind: DispatchFailureKind,
    pub message: String,
}

impl std::fmt::Display for DispatchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for DispatchFailure {}

/// A possession challenge's hold is over at its deadline.
pub fn hold_expired(deadline: Instant, now: Instant) -> bool {
    now >= deadline
}

/// The fleet presence branch exists only when a verifier is compiled in.
/// Without it, an unsolicited presence must never start a direct dial/adopt.
pub fn fleet_presence_allowed(is_fleet_channel: bool) -> bool {
    cfg!(feature = "fleet") && is_fleet_channel
}

/// What the receive dispatch does with a transport-offer from a peer whose
/// pending (if any) is decided by `linked_fleet_offer_action`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkedFleetOffer {
    /// A pending already exists for this peer: the offer feeds it. A repeat
    /// offer is a no-op there once the race runs, so nothing is armed twice.
    Feed,
    /// Arm one fleet pending for this offer and feed it. Our sid is the
    /// lower one, so we are the end the fleet adoption arm elects to dial.
    ArmDial,
    /// Arm one fleet pending for this offer and feed it, as the answer to
    /// the peer's dial. Our sid is the higher one: we never dial this peer
    /// on presence, only reply to the offer it already sent, so the two ends
    /// still meet on the peer's single attempt and cannot glare.
    ArmAnswer,
    /// Not the linked-fleet case: keep buffering, as before.
    Buffer,
}

/// A re-dial transport-offer arrived from a fleet sibling we already hold a
/// link to (typically the WebRTC fallback), with no direct pending here. The
/// sibling keeps re-offering on the fleet channel, and before this nothing
/// ever armed a pending to consume it: it was buffered forever and the
/// direct path, which alone carries the fleet-hello channel binding, never
/// formed.
///
/// Arm only when every fact holds: a link exists, no pending exists, the
/// offer names a meeting place (`ch`) that is exactly this fleet's channel,
/// and the link is fleet-shaped (`recv::fleet::shaped_link`). A `ch`-less
/// unicast offer and an offer for any other channel keep the old behavior.
///
/// A peer we saw ON THE FLEET CHANNEL counts as fleet-shaped here even when
/// its link still carries a pair expectation. The two ends can file the same
/// peer under different relationships: the peer still holds us as a paired
/// device while we forgot it, so its link keeps the pair expectation, the
/// link was never fleet-shaped, the fleet direct was never armed on either
/// end, and the peer sat with no transport at all until the silence watchdog
/// tore the link down. The fleet relationship is the certificate-proven one,
/// so it wins here.
///
/// Arming grants NO authority: the link stays fleet-pending until the fleet
/// hello verifies, and that verification is where a revoked or forgotten
/// device is refused. A peer that was never seen on the fleet channel is not
/// fleet-pending, so a pair-only peer keeps the old behaviour, and a pending
/// still wins earlier, because a pending is fed, not armed.
pub fn linked_fleet_offer_action(
    has_link: bool,
    has_pending: bool,
    offer_ch: Option<&str>,
    fleet_ch: Option<&str>,
    link_is_fleet_shaped: bool,
    peer_is_fleet_pending: bool,
    my_id: &str,
    pid: &str,
) -> LinkedFleetOffer {
    if has_pending {
        return LinkedFleetOffer::Feed;
    }
    if !has_link || !(link_is_fleet_shaped || peer_is_fleet_pending) {
        return LinkedFleetOffer::Buffer;
    }
    let on_fleet_channel = match (offer_ch, fleet_ch) {
        (Some(offer), Some(fleet)) => !offer.is_empty() && offer == fleet,
        _ => false,
    };
    if !on_fleet_channel {
        return LinkedFleetOffer::Buffer;
    }
    if my_id < pid {
        LinkedFleetOffer::ArmDial
    } else {
        LinkedFleetOffer::ArmAnswer
    }
}

/// The settle timeout reason, shared by the expiry deny and the client.
pub fn settle_timeout_reason(ms: u64) -> String {
    format!("identity not proven within {ms} ms; retry")
}

/// Refusal send for unsettled opens (park-time fast denies and sweep
/// expiry): always an l2-close carrying the specific reason, so the
/// initiator can retry cheaply instead of timing out.
async fn deny_unsettled(
    t: &Arc<dyn filament_transport::net::Transport>,
    sid: u32,
    kind: ParkKind,
    reason: &str,
    log: &dyn LogSink,
) {
    log.say(&format!("l2: {kind:?} unsettled open denied: {reason}"));
    let _ = t
        .send_control(&serde_json::json!({ "type": "l2-close", "sid": sid, "err": reason }))
        .await;
}

/// Answer a dial from a device this daemon no longer recognizes (it was
/// forgotten here while we ran) with the refusal, over signaling: no link is
/// built for it, and its sender reports the reason at once instead of
/// waiting out its establishment window.
/// A named close for an open this build does not serve. Valid L2 sids get a
/// frame; malformed opens cannot be answered on a stream that does not exist.
fn unserved_open_close(v: &Value, reason: &str) -> Option<Value> {
    let sid = l2::wire_sid(v).filter(|sid| l2::is_l2_sid(*sid))?;
    Some(json!({
        "type": "l2-close",
        "sid": sid,
        "err": reason,
    }))
}

async fn refuse_unserved_open(conn: &Conn, pid: &str, v: &Value, reason: &str) {
    let Some(close) = unserved_open_close(v, reason) else {
        return;
    };
    if let Some(t) = conn.transport_of(pid) {
        let _ = t.send_control(&close).await;
    }
}

async fn refuse_unrecognized_dial(sio: &filament_signal::Client, pid: &str, log: &dyn LogSink) {
    let refusal = crate::refusal::Refusal::new(crate::refusal::Code::Unrecognized, None);
    let mut data = json!({ "type": "not-recognized", "reason": refusal.reason });
    refusal.annotate(&mut data);
    let _ = sio.emit("signal", json!({ "to": pid, "data": data })).await;
    log.debug(&format!(
        "refused a dial from {pid}: a device forgotten here"
    ));
}

/// The honest "not recognized" answer for a peer that dials on a meeting place
/// we forgot or revoked.
///
/// The peer is waiting for this answer, and the truth does not change because
/// we still hold a link to it: a stale link used to suppress the answer, so
/// the forgotten device appeared, never connected, and said nothing about the
/// owner. Only a live direct pending suppresses the answer: that means we are
/// dialing this peer right now on the same credential, so its offer is part
/// of our own race rather than a claim to be admitted.
///
/// The answer is a refusal over signaling: it builds no link and grants no
/// authority, so a peer that gets it cannot use it as a second path.
///
/// `_has_link` is deliberately NOT consulted: a stale link must not swallow
/// the answer. It stays in the signature so the rule is stated in one place
/// and the tests can say "a link exists" out loud.
pub fn refuse_forgotten_dial(
    has_direct_pending: bool,
    _has_link: bool,
    offer_channel_forgotten: bool,
) -> bool {
    offer_channel_forgotten && !has_direct_pending
}

/// One fleet arm per peer per window.
///
/// The fleet arm sites are driven by repeated events: the server re-pushes the
/// roster on every sync tick, and a sibling re-offers its transport every
/// ~1.2 s. Each arm starts a direct attempt, and a retired attempt leaves a
/// tombstone in the retirement drain, which is bounded (16). Armed without a
/// bound, a handful of peers fill that drain in seconds and then EVERY direct
/// attempt fails closed ("retirement drain capacity full"), which reads as
/// "can't reach the tunlion server" on the whole fleet.
pub fn fleet_arm_allowed(last_armed_at: Option<Instant>, now: Instant, cooldown: Duration) -> bool {
    match last_armed_at {
        Some(at) => now.duration_since(at) >= cooldown,
        None => true,
    }
}

/// A fleet arm must not take over a LEGITIMATE PAIR link.
///
/// `expected_secret` is the secret the link is bound to (a pair secret, or the
/// fleet rendezvous secret, which is never a store entry), `secret_is_held`
/// says whether that secret is still in our device store, and `trusted` is the
/// link's own standing.
///
/// - A link whose secret we STILL hold is a live pair relationship. Arming a
///   fleet direct on it replaces the transport and strips its standing, which
///   breaks the pair path for a device we still know.
/// - A link whose secret we NO LONGER hold is stale: the peer was forgotten or
///   revoked here, so the fleet relationship is exactly what may take it over.
///   This is the restart case the fix is for.
/// - A trusted link with NO secret has unknown standing (a code ceremony, an
///   ephemeral link), so it is left alone.
pub fn fleet_arm_skips_pair_link(
    trusted: bool,
    expected_secret: Option<&str>,
    secret_is_held: bool,
) -> bool {
    match expected_secret {
        Some(_) => secret_is_held,
        None => trusted,
    }
}

/// Does a live PAIR link to `pid` block a fleet arm? The one place every
/// fleet arm site (the roster push, the one-shot dialer's offer, the linked
/// sibling's offer) reads the link and the store for
/// `fleet_arm_skips_pair_link`, so no site can arm over a pair link another
/// site would have left alone. `devices` is the device store as the caller
/// holds it now.
///
/// Residual race, not closed here: the rule reads the link as it is when the
/// fleet event arrives. If the fleet KnownPeer for a device arrives BEFORE its
/// pair KnownPeer, there is no pair link yet to protect, so the fleet arm
/// proceeds and the pair establish that follows meets a fleet-pending link.
pub fn fleet_arm_blocked_by_pair_link(conn: &Conn, pid: &str, devices: &[(String, String)]) -> bool {
    let link = conn.link(pid);
    let trusted = link.map(|l| l.trusted).unwrap_or(false);
    let expected = link.and_then(|l| l.expected_secret.as_ref().map(|(_, s)| s.as_str()));
    let held = expected.is_some_and(|s| devices.iter().any(|(_, d)| d == s));
    fleet_arm_skips_pair_link(trusted, expected, held)
}

/// What a binding epoch rotation does to the fleet standing.
///
/// The binding moved to `installed`, so what an OLDER binding proved is
/// stale. A fleet sibling verified on an older epoch must verify again on the
/// new one: its verdict is dropped and the hello is queued again, otherwise it
/// stays a non-sibling forever (the reset to Delegated would never be undone).
/// A verdict already earned on `installed` is kept: the peer can rotate first
/// and greet us on the new binding before our own rotation is processed, and
/// it will not greet us again (`fleet_bind::Standing`).
pub fn fleet_standing_after_rotation(
    standing: &mut fleet_bind::Standing,
    verified: &mut std::collections::HashSet<String>,
    pending: &mut std::collections::HashSet<String>,
    pid: &str,
    installed: fleet_bind::Epoch,
) -> bool {
    if standing.rotated(pid, installed) && verified.remove(pid) {
        pending.insert(pid.to_string());
        true
    } else {
        false
    }
}

/// The binding epoch of the link installed for `pid` now.
pub fn link_epoch(conn: &Conn, pid: &str) -> Option<fleet_bind::Epoch> {
    conn.link(pid).map(|l| fleet_bind::Epoch {
        generation: l.generation,
        source: l.source,
    })
}

/// Record a verified fleet hello: the verdict, stamped with the binding epoch
/// it was earned on, and the link's sibling standing. `verified_name` is
/// resolved by the caller from the PROVEN certificate key, never from a name
/// the peer sent. Returns whether the verdict is new for this pid.
#[allow(clippy::too_many_arguments)]
pub fn admit_verified_fleet_hello(
    conn: &mut Conn,
    standing: &mut fleet_bind::Standing,
    verified: &mut std::collections::HashSet<String>,
    pid: &str,
    verified_name: Option<String>,
    owner_pub: [u8; 32],
    device_pub: [u8; 32],
    cert_expires: u64,
) -> bool {
    let fresh = verified.insert(pid.to_string());
    if let Some(e) = link_epoch(conn, pid) {
        standing.verified(pid, e);
    }
    if let Some(l) = conn.link_mut(pid) {
        l.verified_name = verified_name;
        l.admit_fleet(owner_pub, device_pub, cert_expires);
    }
    fresh
}

/// The outcome of ONE peer's step (adopt, answer, a control reply) inside the
/// serving loop.
///
/// The daemon (`up`) serves every peer from this one loop, so a bare `?` on a
/// per-peer step ended the process for all of them. A two-machine run lost
/// its daemon 9 s after a restart to one peer's ICE-config timeout ("direct
/// fallback adoption failed ... no answer within 3s"). In the daemon the
/// failure is logged and the step is skipped (`Ok(None)`): the steps routed
/// here leave the peer's existing state intact on error (an establish builds
/// before it destroys), and the next roster push, warm-hold tick or retry
/// rung drives that peer again. A one-shot `receive` has exactly one sender,
/// so there the error still ends the run, unchanged, with its exit code.
fn peer_step<T>(
    daemon: bool,
    pid: &str,
    what: &str,
    r: Result<T>,
    log: &dyn LogSink,
) -> Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if daemon => {
            log.debug(&format!(
                "tunlion: PEER-STEP-FAILED peer={pid} step={what}: {e:#}; the daemon keeps serving"
            ));
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Front a waiting question on the sticky line. A presentation with no screen
/// can only report that (`Ask::Unshown`), so the question goes to the log sink
/// instead: a pending ask must never become a hang on a prompt nobody saw.
///
/// `announced` says the caller already printed the permanent copy of `q` (C25:
/// nothing is asked invisibly), so a screen-less host does not print it twice.
fn front_question(present: &dyn Presentation, log: &dyn LogSink, q: &str, announced: bool) {
    if present.sticky_ask(q) == Ask::Unshown && !announced {
        log.critical(q);
    }
}

fn log_ctl_rx<'a>(pid: &str, ty: Option<&'a str>, log: &dyn LogSink) -> Option<&'a str> {
    log.debug(&format!("ctl rx {} <- {pid}", ty.unwrap_or("?")));
    ty
}

/// May this overlay key hold a route here? Not when its device was revoked,
/// and not once the invitation that admitted it ended: a route is access too,
/// the one a device keeps without opening anything.
pub fn overlay_key_refused(ports: &RecvPorts, host: &dyn HostServices, pubkey: &[u8; 32]) -> bool {
    ports.identity.device_cert_revoked(pubkey)
        || host
            .delegated_access_for(pubkey)
            .is_some_and(|a| a.expired(filament_id::now_secs()))
}

/// The decline for an offer the gate refused. A refusal with a known cause
/// (access expired, device revoked, outside the ceiling) travels as a TYPED
/// refusal carrying the reason, so the sender prints why ("access expired at
/// ...") instead of a bare "declined" that reads as a person saying no. A
/// plain no stays a plain decline. Pure.
pub fn policy_decline_msg(id: &str, reason: Option<&str>) -> Value {
    match reason.and_then(|r| crate::refusal::code_from_reason(r).map(|c| (c, r))) {
        Some((code, r)) => protocol::refuse_msg(id, code.as_wire(), r),
        None => protocol::decline_msg(id),
    }
}

/// May a parked open's re-drive overturn this deny once the peer proves its
/// key? Only when the deny could be ABOUT the missing proof. Expiry, the
/// enrolment ceiling, revocation (of the device or of a grant), an explicit
/// owner deny and an unrecognized device are decisions no proof changes, so
/// their verdict is final at once. Pure, so the rule is unit-testable.
pub fn deny_is_proof_attributable(reason: &str) -> bool {
    let r = reason.trim();
    let final_prefixes = [
        crate::refusal::EXPIRED_PREFIX,
        crate::refusal::CEILING_REASON,
        cap::REVOKED_REASON,
        "device revoked",
        "shell revoked for",
        "explicitly denied",
        crate::refusal::UNRECOGNIZED_REASON,
    ];
    !final_prefixes.iter().any(|p| r.starts_with(p))
}

/// Settle-then-evaluate, called with an ALREADY-DENIED verdict: decide
/// first, park only when the deny is attributable to the unproven binding.
/// Allows proceed untouched (this fn never runs for them), so legacy
/// shadow allows -- including secret-paired granted peers with no resolved
/// cert -- behave exactly as before. Parks only when ALL hold: binding not
/// Proven, a known device key that can become Proven, neither revoked nor
/// explicitly denied (durable states keep their live verdict), and budget
/// remains. Returns true when the caller must return immediately, having
/// either parked or sent the fast deny itself.
pub async fn park_on_deny(
    known_device: &(dyn Fn(&[u8; 32]) -> bool + Send + Sync),
    revoked: &(dyn Fn(&[u8; 32]) -> bool + Send + Sync),
    delegated_expired: &(dyn Fn(&[u8; 32]) -> bool + Send + Sync),
    denied: &(dyn Fn(&str, &str) -> bool + Send + Sync),
    settle_ms: u64,
    parked: &mut Vec<ParkedOpen>,
    conn: &Conn,
    pid: &str,
    kind: ParkKind,
    t: &Arc<dyn filament_transport::net::Transport>,
    sid: u32,
    v: &Value,
    gate_reason: &str,
) -> bool {
    let (binding_proven, device_pub, generation, name) = match conn.link(pid) {
        Some(l) => (
            l.identity_binding == cap::BindingStrength::Proven,
            l.identity_device_pub,
            l.generation,
            l.verified_name.clone(),
        ),
        None => (false, None, 0, None),
    };
    // Settled, revoked, or explicitly denied: the live verdict stands,
    // whatever it was, and the caller emits it (with its enqueue tell).
    // Only an unproven, known, revocable identity parks.
    if binding_proven {
        return false;
    }
    // A proof can only ever supply PROOF. A deny whose reason is something a
    // proof cannot change (the access expired, the ceiling excludes it, the
    // device was revoked or explicitly denied) is final: parking it handed the
    // verdict to the re-drive, and the re-drive overturned an expiry it had
    // no business touching (the exec ran ~2.5 min past the invitation end).
    if !deny_is_proof_attributable(gate_reason) {
        return false;
    }
    // No resolved key: there is nothing for a hold to bind to, so the LIVE
    // verdict stands -- the caller sends its own reason and raises the
    // access request. Answering here would replace a real denial ("no shell
    // grant") with a retry hint and suppress the requestable tell.
    let Some(device_pub) = device_pub else {
        return false;
    };
    // "Known key" means it resolves to a device record: an unresolved key
    // cannot become Proven against a record, so it must not occupy hold
    // budget (a stream of unknown-key opens would otherwise fill the queue).
    if !known_device(&device_pub) {
        return false;
    }
    if revoked(&device_pub) {
        return false;
    }
    if delegated_expired(&device_pub) {
        return false;
    }
    if let Some(n) = name.as_deref() {
        if denied(n, kind.denied_cap()) {
            return false;
        }
    }
    let per_link = parked.iter().filter(|p| p.pid == pid).count();
    if !park_budget_ok(per_link, parked.len()) {
        deny_unsettled(t, sid, kind, "identity settling, retry", conn.log.as_ref()).await;
        return true;
    }
    let ms = settle_ms;
    parked.push(ParkedOpen {
        pid: pid.to_string(),
        device_pub,
        generation,
        kind,
        v: v.clone(),
        sid,
        deadline: Instant::now() + Duration::from_millis(ms),
        settle_ms: ms,
    });
    conn.log.say(&format!(
        "l2: {kind:?} open parked {ms}ms for identity proof (gate said: {gate_reason})"
    ));
    true
}

/// The refusal for a shell-class open while serving is OFF here (`off` is
/// ShellOff or TunnelOff). The ceiling-aware decision and the one consent ask
/// moved to `crate::shell::off` with the admission endpoint; this
/// keeps the old call-site name for `l2-open` and `shell-bootstrap`, and is not
/// a second rule.
fn serving_off_refusal(
    conn: &Conn,
    pid: &str,
    off: crate::refusal::Code,
) -> crate::refusal::Refusal {
    crate::shell::off::serving_off_refusal(conn, pid, off)
}

/// Whether an offer is accepted without asking, before the capability layer.
/// A daemon accepts only proven links (the caller may also pass an exact
/// authenticated LAN DEVICE binding it has already checked against the current
/// store; that is baseline transfer consent, not link trust). A foreground
/// receive accepts on `-y`, on a re-enqueued answer the person already gave, on
/// a proven link, on the resume of a partial it already accepted, and on the
/// CODE: typing the code a sender's ceremony was bound to is the consent
/// (`receive --help`). Pure.
pub fn offer_has_consent(
    daemon: bool,
    yes: bool,
    consented: bool,
    link_trusted: bool,
    resuming_partial: bool,
    code_consent: bool,
) -> bool {
    if daemon {
        link_trusted
    } else {
        yes || consented || link_trusted || resuming_partial || code_consent
    }
}

/// The `file-offer` transfer gate, exactly as the receive loop composes it:
/// the signed-store outcome under the trust floor, the fleet inputs, the
/// FleetSibling mapping, the pair mapping, then the injected policy site.
/// `landing_in_bounds` is the caller's verified drop-dir bound. Returns
/// `(allowed, cap_reason, decision)`. A function (not an inline block) so the
/// composition the loop runs is the one its tests drive.
#[allow(clippy::too_many_arguments)]
pub(crate) fn file_offer_transfer_gate(
    conn: &mut Conn,
    pid: &str,
    sibling: &crate::shell_gate::SiblingFacts,
    legacy_ok: bool,
    link_trusted: bool,
    authoritative: bool,
    landing_in_bounds: bool,
    sender_name: &str,
    log: &dyn LogSink,
) -> (bool, Option<String>, cap::GateDecision) {
    let host = conn.host.clone();
    let az = crate::shell_gate::peer_authz(conn, pid);
    let (idev, iusr, binding, expires, cert_revoked, ak_caps) = az.parts();
    let store = host.cap_store();
    let now = host.now_secs();
    let outcome = cap::authorize_in(&store, "self", cap::CAP_TRANSFER, idev, iusr, ak_caps, now);
    // Trust floor: under authoritative, an untrusted link
    // must never authorize transfer (pair-proof vs device-key).
    let outcome = cap::cap_trust_floor(&outcome, link_trusted, binding, authoritative);
    let (own_user, has_grant) =
        cap::fleet_inputs_in(&store, "self", cap::CAP_TRANSFER, idev, iusr, ak_caps, now);
    // FleetSibling: the kind implies transfer into the drop
    // dir and nothing else; grants from either source count.
    let (scoped_in_bounds, has_grant) = crate::shell_gate::sibling_gate_inputs(
        sibling,
        cap::CAP_TRANSFER,
        landing_in_bounds,
        has_grant,
    );
    // Pair: this device's own record transfer grant counts as
    // an explicit grant in authoritative mode too. A deny
    // recorded for transfer keeps it from counting.
    let (outcome, has_grant) = crate::shell_gate::pair_facts(conn, pid, cap::CAP_TRANSFER, ak_caps)
        .apply(outcome, has_grant);
    // No deny list is consulted on the transfer path today;
    // false preserves that exactly.
    let d = host.cap_gate_effective(CapGate {
        legacy_allowed: legacy_ok,
        outcome: &outcome,
        action: cap::CAP_TRANSFER,
        resource: "self",
        device_pub: idev,
        user_pub: iusr,
        binding,
        cert_expires: expires,
        auth_key_caps: ak_caps,
        own_user_pub: own_user.as_ref(),
        scoped_in_bounds,
        has_explicit_grant: has_grant,
        cert_revoked,
        identity_state: conn.identity_state_of(pid),
        // A sibling's local deny wins over its kind default and grants;
        // no deny list is consulted for anyone else on this path.
        denied: sibling.denied,
        ceiling_authorizes: false,
    });
    let reason = if let cap::GateDecision::Deny { cap_reason } = &d {
        cap_reason.clone()
    } else {
        None
    };
    log.debug(&format!(
        "transfer-gate: from={sender_name} allowed={} legacy_ok={legacy_ok} trusted={link_trusted} binding={binding:?} own_user={} has_grant={has_grant} in_bounds={scoped_in_bounds} revoked={cert_revoked} authoritative={} reason={:?}",
        d.allowed(),
        own_user.is_some(),
        authoritative,
        reason
    ));
    (d.allowed(), reason, d)
}

/// Why a code receive ended with no sender authenticated. "Older version" was
/// said for every expiry, including when other codes' senders sharing the room
/// ran their (current) ceremonies at us. Say it only when no peer ran one. Pure.
pub fn recv_pake_expired_message(any_pake_heard: bool, budget_secs: u64) -> String {
    if any_pake_heard {
        format!(
            "no device in the sender's room completed the encrypted handshake for this code within {budget_secs}s: \
             the code may be mistyped, or its sender stopped waiting. Nothing was received; ask for a FRESH code."
        )
    } else {
        "the other device uses an older version and can't send securely over a code. Update it (or this CLI) so the transfer runs the encrypted handshake. Nothing was received.".to_string()
    }
}

/// One stream already open for the file a re-offer names: who it belongs
/// to, which transfer, and the link build it was accepted on.
pub struct Lingering<'a> {
    pub pid: &'a str,
    pub id: &'a str,
    pub accepted_on: Option<net::SourceId>,
}

/// Whether a re-offer is the same sender replacing its own lingering
/// stream(s) for that file. Such a sender has judged those streams dead, and
/// the transport its pid maps to now is the fresh link it re-dialed, so that
/// link's activity says nothing about the old stream. Pure.
///
/// Two shapes. A resume: the sender saw our accept, streamed, and asks to
/// continue. And the SAME transfer offered again without resume over a link
/// rebuilt since we accepted it: the sender never saw our `file-accept` (our
/// channel died before it arrived, the half-open link), re-dialed, and asked
/// again. Nothing can flow on that stream (the link it was accepted on is
/// gone, and a sender streams nothing before it sees the accept), so the
/// "first stream wins" rule would only wedge the send. On the link the stream
/// was accepted on, a repeated offer stays a duplicate: that accept may still
/// arrive.
pub fn resume_replaces_own_stream<'a>(
    is_resume: bool,
    lingering: impl Iterator<Item = Lingering<'a>>,
    offering_pid: &str,
    offer_id: &str,
    link_source: Option<net::SourceId>,
) -> bool {
    let mut reasked = true;
    for l in lingering {
        if l.pid != offering_pid {
            return false;
        }
        reasked &= l.id == offer_id && l.accepted_on.is_some() && l.accepted_on != link_source;
    }
    is_resume || reasked
}

/// Whether a re-offer is the same transfer MOVED to another link by its
/// sender: every lingering stream for that file carries the offer's transfer
/// id, sits on a different link, and that link proved the same device as the
/// one offering now. A transfer id is minted by one sender process (its random
/// uid and the file's index), so the same id from the same proven device is
/// that process, and it streams a transfer over one link at a time. A send
/// riding its daemon's warm link that fell back to its own link does exactly
/// this; the daemon's link can read busy for a while after, and the "first
/// stream wins" rule would ignore the resume and wedge the send. A device that
/// is not proven on either link never matches. Pure.
pub fn transfer_moved_link<'a>(
    lingering: impl Iterator<Item = (&'a str, &'a str, Option<&'a str>)>,
    offering_pid: &str,
    offer_id: &str,
    offering_device: Option<&str>,
) -> bool {
    let Some(device) = offering_device else {
        return false;
    };
    let mut any = false;
    for (pid, id, held_by) in lingering {
        if pid == offering_pid || id != offer_id || held_by != Some(device) {
            return false;
        }
        any = true;
    }
    any
}

/// `receive -o -`: the open stdout streams a new offer is the same transfer
/// as. Same transfer id, from the same signaling peer or (after a re-dial)
/// the same verified sender. Pure. Stdout cannot seek, so every key returned
/// is a stream whose sink the offer must continue, never a second sink.
pub fn stdout_streams_of_transfer<'a>(
    open: impl Iterator<Item = (&'a (String, u32), &'a str, Option<&'a str>)>,
    offering_pid: &str,
    offer_id: &str,
    offering_sender: Option<&str>,
) -> Vec<(String, u32)> {
    open.filter(|(k, id, sender)| {
        *id == offer_id
            && (k.0 == offering_pid || (sender.is_some() && *sender == offering_sender))
    })
    .map(|(k, _, _)| k.clone())
    .collect()
}

/// Whether a receive that has finished its files may start its quiet exit, and
/// the line it prints. Pure. `idle` = nothing in flight and no question open.
/// A one-time CODE receive also ends while its sender is still connected: a
/// browser keeps its tab and link open after the files are acked, so waiting for
/// the link to go (the rule for everyone else) waited forever (launch matrix B03).
pub fn quiet_exit_reason(
    completed: usize,
    keep_open: bool,
    idle: bool,
    links_clear: bool,
    code_only: bool,
) -> Option<&'static str> {
    if completed == 0 || keep_open || !idle {
        return None;
    }
    if links_clear {
        Some("  (peer-left never arrived, exiting on quiet)")
    } else if code_only {
        Some("  (the sender is still connected but sent nothing more; a code receive ends here, add --keep-open to wait for more files)")
    } else {
        None
    }
}

/// Whether a one-shot receive has waited past its deadline with nothing kept.
/// Pure so the boundary is testable without a socket. No timeout (or 0) means
/// "wait without limit"; anything already received means the deadline no
/// longer applies, because the transfer happened.
pub fn receive_timed_out(elapsed: Duration, timeout: Option<Duration>, completed: usize) -> bool {
    completed == 0 && timeout.is_some_and(|d| !d.is_zero() && elapsed >= d)
}

/// The real producer of an invalid `--expect-sha256` failure.
pub fn validate_expect_sha256(value: Option<&str>) -> Result<()> {
    match value {
        Some(expected) if !valid_sha256(expected) => Err(anyhow::Error::new(DispatchFailure {
            kind: DispatchFailureKind::Usage,
            message: "--expect-sha256 must be exactly 64 hexadecimal characters".into(),
        })),
        _ => Ok(()),
    }
}

/// The real producer of the one-shot "nothing arrived" failure.
pub fn receive_timeout_failure(secs: u64) -> DispatchFailure {
    DispatchFailure {
        kind: DispatchFailureKind::Unreachable,
        message: format!("nothing arrived within {secs}s: no sender offered a transfer"),
    }
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && hex::decode(value).is_ok_and(|digest| digest.len() == 32)
}

fn sha256_matches(expected: &str, offered: Option<&str>) -> bool {
    let (Ok(expected), Some(offered)) = (hex::decode(expected), offered) else {
        return false;
    };
    expected.len() == 32
        && hex::decode(offered).is_ok_and(|offered| offered.len() == 32 && offered == expected)
}

/// CLI process adapter. The driver below returns after its owned cleanup;
/// only this adapter translates cancellation into the CLI signal exit policy.

// ---- moved from recv_driver/recv_run ----

pub async fn drive(
    server: &str,
    code: Option<String>,
    dir: PathBuf,
    yes: bool,
    room: Option<String>,
    to: Option<String>,
    keep_open: bool,
    timeout: Option<u64>,
    expect_sha256: Option<String>,
    relay: bool,
    remember: Option<String>,
    daemon: bool,
    output: Option<String>,
    shell_policy: ShellPolicy,
    shell_user: Option<String>,
    no_proxy_fallback: bool,
    transport_context: filament_transport::TransportContext,
    log: Arc<dyn LogSink>,
    host: Arc<dyn HostServices>,
    mut ports: RecvPorts,
    report: RecvReport,
    stop: &crate::driver::Cancellation,
    readiness: &crate::driver::Readiness,
    cleanup: &mut RecvCleanup,
) -> DriverOutcome<Result<()>> {
    let outcome = stop
        .run(recv_run(
            server,
            code,
            dir,
            yes,
            room,
            to,
            keep_open,
            timeout,
            expect_sha256,
            relay,
            remember,
            daemon,
            output,
            shell_policy,
            shell_user,
            no_proxy_fallback,
            transport_context,
            log.clone(),
            host,
            ports,
            report,
            stop,
            readiness,
            cleanup,
        ))
        .await;
    cleanup.finish(log.as_ref()).await;
    let stdin_outcome = cleanup.stdin_outcome;
    // A signal received during cleanup still has its signal-specific outcome.
    if stop.is_cancelled() {
        return DriverOutcome::Cancelled;
    }
    match (outcome, stdin_outcome) {
        (DriverOutcome::Returned(Ok(())), crate::recv::ports::StdinOutcome::Detached(reason)) => {
            DriverOutcome::Returned(Err(anyhow::anyhow!(
                "stdin reader detached during cleanup: {reason}"
            )))
        }
        (outcome, _) => outcome,
    }
}

/// A received Control deferred for later re-dispatch, with the immutable source
/// captured at first handling. The source is replayed with the event so the
/// final gate can still reject it if the link was replaced meanwhile.
#[derive(Clone)]
pub struct DeferredControl {
    pub value: Value,
    pub source: Option<net::SourceId>,
}

impl DeferredControl {
    /// Rebuild the event with its original provenance. No source means this was
    /// loop-authored, so it uses the explicit trusted-internal variant.
    pub fn into_event(self, pid: &str) -> Ev {
        match self.source {
            Some(source) => Ev::Sourced {
                pid: pid.to_string(),
                source,
                inner: Box::new(Ev::Control(pid.to_string(), self.value)),
            },
            None => Ev::LocalControl(pid.to_string(), self.value),
        }
    }
}

/// Receive-transfer and consent state for one dispatch.
pub struct RecvState {
    pub by_sid: HashMap<(String, u32), IncomingFile>,
    /// Streams whose completion (fsync, whole-file check, rename) is running
    /// off the loop, keyed like `by_sid`. Each left `by_sid` when its
    /// completion was queued and is answered when the result comes back.
    pub completing: HashMap<(String, u32), CompletionInFlight>,
    pub verify_fails: HashMap<String, u32>,
    pub completed: usize,
    pub ever_received: bool,
    pub pending: std::collections::VecDeque<(String, DeferredControl)>,
    pub pending_proven: Arc<Mutex<HashMap<String, (Arc<dyn Transport>, Instant)>>>,
    pub question_open: Arc<std::sync::atomic::AtomicBool>,
    pub question_shown: Instant,
    pub recv_pending_offers: HashMap<String, DeferredControl>,
    pub recv_cers: HashMap<String, Ceremony>,
    pub recv_deadlines: HashMap<String, Instant>,
    /// The fsyncs of parked streams' partials, running off the loop
    /// (`RecvState::park`). The exit joins them before it reports done.
    pub parking: Vec<tokio::task::JoinHandle<()>>,
}

/// One receive completion running off the loop (`start_completion`).
pub struct CompletionInFlight {
    /// The transfer id.
    pub id: String,
    /// Re-offers of this transfer that arrived meanwhile, with their link.
    /// They are decided once the completion is answered: by then a stored
    /// file is in the delivery map and the re-offer is re-acked, and one
    /// that was not stored resumes from its partial.
    pub reoffers: Vec<(String, DeferredControl)>,
}

impl RecvState {
    /// Park a stream that left `by_sid`: its partial is kept for a resume.
    /// The fsync runs OFF the loop. It only protects the partial against a
    /// crash: a resume reads the offset the writes left (the file's length
    /// and its meta), not what reached the platter, and no answer waits on
    /// it. The exit joins it.
    pub fn park(&mut self, host: &Arc<dyn HostServices>, inc: IncomingFile) {
        self.parking.retain(|h| !h.is_finished());
        let (f, h) = (inc.file.clone(), host.clone());
        self.parking.push(tokio::spawn(async move {
            let _ = crate::sim_rt::run_blocking(move || {
                let _ = h.sync_received_file(&f);
            })
            .await;
        }));
    }

    /// Park every stream in `by_sid` (see [`RecvState::park`]).
    pub fn park_all(&mut self, host: &Arc<dyn HostServices>) {
        let streams: Vec<IncomingFile> = self.by_sid.drain().map(|(_, inc)| inc).collect();
        for inc in streams {
            self.park(host, inc);
        }
    }

    /// No stream is receiving and none is completing.
    pub fn streams_idle(&self) -> bool {
        self.by_sid.is_empty() && self.completing.is_empty()
    }

    /// The completion in flight for transfer `id`, if any.
    fn completing_id(&mut self, id: &str) -> Option<&mut CompletionInFlight> {
        self.completing.values_mut().find(|c| c.id == id)
    }
}

/// Resources retained when the inline driver is cancelled at ANY yielding
/// await, including setup/maintenance (not just next_ev). This is deliberately
/// not an owner of all lower-layer tasks or a durable/no-thread stop promise.
/// `watchdog` owns one diagnostic OS thread plus its stop handle; it does not
/// own receive-driver work. `writers` owns the blocking writes admitted by
/// `Ev::Chunk` and joins (never aborts) them before `state` is flushed.
#[derive(Default)]
pub struct RecvCleanup {
    state: Option<RecvState>,
    conn: Option<Conn>,
    signaling: Option<filament_signal::Client>,
    tasks: crate::recv::lifecycle::Tasks,
    writers: WriterTasks,
    watchdog: crate::recv::lifecycle::LoopWatchdog,
    stdin: Option<Box<dyn crate::recv::ports::StdinOwner>>,
    stdin_outcome: crate::recv::ports::StdinOutcome,
    sync_tasks: SyncTasks,
    /// Test-only observation of the cleanup order (`finish` also records the
    /// static phases used by the older tests). A gated writer pushes into the
    /// same trace, so ordering is observable across the blocking-pool thread.
    #[cfg(test)]
    trace: Option<Arc<Mutex<Vec<&'static str>>>>,
}

/// How long one C30 state ping may take before it is abandoned.
const STATE_PING_BOUND: Duration = Duration::from_secs(2);

/// Send one link's C30 state ping off the event loop. The ping is a
/// best-effort snapshot, refreshed every ~10 s, and a control write on a link
/// whose peer is frozen, half-open or behind a partition blocks on flow
/// control. Awaited inline, even under its 2 s bound, it held the daemon loop
/// once per such link in the `reap` phase (chaos finding b5980957f8: all three
/// daemons 1.4 to 2.0 s in reap/none in the same tick). A link whose previous
/// ping is still in flight gets no second one, so a wedged link holds at most
/// one task.
fn spawn_state_ping(
    inflight: &mut HashMap<String, tokio::task::JoinHandle<()>>,
    pid: &str,
    t: Arc<dyn Transport>,
    msg: Value,
) {
    if inflight.get(pid).is_some_and(|h| !h.is_finished()) {
        return;
    }
    let task = tokio::spawn(async move {
        let _ = tokio::time::timeout(STATE_PING_BOUND, t.send_control(&msg)).await;
    });
    inflight.insert(pid.to_string(), task);
}

/// One served sync task. In a reduced profile the type is inert so the loop's
/// ownership methods stay unconditional.
#[cfg(feature = "mount-server")]
pub(crate) struct SyncTask(pub(crate) crate::sync::serving::SyncServeTask);
#[cfg(not(feature = "mount-server"))]
pub(crate) struct SyncTask;

impl SyncTask {
    #[cfg(feature = "mount-server")]
    fn cancel(&self) {
        self.0.cancel();
    }
    #[cfg(not(feature = "mount-server"))]
    fn cancel(&self) {}

    /// Join this task, but never past `deadline`: a task still running then
    /// is aborted and reported as an error, so the owning event loop cannot
    /// park on a served sync stuck somewhere cancellation does not reach.
    #[cfg(feature = "mount-server")]
    async fn join(self, deadline: tokio::time::Instant) -> Result<(), String> {
        let bound = deadline.saturating_duration_since(tokio::time::Instant::now());
        match self.0.join_within(bound).await {
            crate::sync::BoundedJoin::Joined(Ok(result)) => result,
            crate::sync::BoundedJoin::Joined(Err(error)) => Err(error.to_string()),
            crate::sync::BoundedJoin::Aborted => Err(format!(
                "did not stop within {}s of cancel; aborted",
                crate::sync::SYNC_JOIN_BOUND.as_secs()
            )),
        }
    }
    #[cfg(not(feature = "mount-server"))]
    async fn join(self, _deadline: tokio::time::Instant) -> Result<(), String> {
        Ok(())
    }

    #[cfg(feature = "mount-server")]
    fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
    #[cfg(not(feature = "mount-server"))]
    fn is_finished(&self) -> bool {
        true
    }
}

#[derive(Clone, Default)]
struct SyncTasks(Arc<Mutex<HashMap<(String, u32), SyncTask>>>);

/// Owns the blocking `pwrite_at`/stdout writers admitted by this invocation.
///
/// This is deliberately separate from [`crate::recv::lifecycle::Tasks`]: that
/// owner aborts on stop, and aborting a `spawn_blocking` task does not stop the
/// OS write it is running. A write admitted by `Ev::Chunk` must therefore be
/// joined, never aborted, before its `.part` is flushed or stdout is called
/// delivered. Completed handles are reaped during the event loop so a daemon
/// does not accumulate one handle per chunk for its whole life.
#[derive(Clone, Default)]
struct WriterTasks {
    next: Arc<AtomicU64>,
    tasks: Arc<Mutex<HashMap<u64, WriterTask>>>,
}

struct WriterTask {
    pid: String,
    sid: u32,
    handle: tokio::task::JoinHandle<()>,
}

impl WriterTasks {
    /// Register a write at spawn time. There is no await between the spawn and
    /// the registration, so a cancelled dispatch cannot drop the handle before
    /// the invocation's cleanup owns it.
    fn spawn<F>(&self, pid: String, sid: u32, write: F)
    where
        F: FnOnce() + Send + 'static,
    {
        #[cfg(not(feature = "sim"))]
        let handle = tokio::task::spawn_blocking(write);
        #[cfg(feature = "sim")]
        let handle = if crate::sim_rt::is_sim_blocking_inline() {
            write();
            tokio::spawn(std::future::ready(()))
        } else {
            tokio::task::spawn_blocking(write)
        };
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.tasks
            .lock()
            .unwrap()
            .insert(id, WriterTask { pid, sid, handle });
    }

    /// Join writers that already finished, releasing their handles. A running
    /// write stays owned; a panic is reported here instead of being lost with
    /// the detached handle.
    async fn reap(&self, log: &dyn LogSink) {
        let finished: Vec<u64> = self
            .tasks
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, task)| task.handle.is_finished())
            .map(|(id, _)| *id)
            .collect();
        for id in finished {
            // Drop the guard before the await: see SyncTasks::reap_sync_tasks.
            let task = self.tasks.lock().unwrap().remove(&id);
            if let Some(task) = task {
                report_writer_join(log, &task.pid, task.sid, task.handle.await);
            }
        }
    }

    /// Join this stream's writers before a verify re-request re-arms its
    /// completion gate. A post-decrement writer that has not yet reached its
    /// claim would otherwise be able to claim the next generation. At an
    /// inflight==0 retry point these writers have finished their bytes and are
    /// only returning, so this is bounded.
    async fn join_sid(&self, pid: &str, sid: u32, log: &dyn LogSink) {
        let ids: Vec<u64> = self
            .tasks
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, task)| task.pid == pid && task.sid == sid)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let task = self.tasks.lock().unwrap().remove(&id);
            if let Some(task) = task {
                report_writer_join(log, &task.pid, task.sid, task.handle.await);
            }
        }
    }

    /// Await every remaining write. Never aborts: the write was admitted and
    /// must finish (or panic) before the caller flushes or finalizes its state.
    async fn join_all(&self, log: &dyn LogSink) {
        let mut joining: Vec<WriterTask> = std::mem::take(&mut *self.tasks.lock().unwrap())
            .into_values()
            .collect();
        for task in joining.drain(..) {
            report_writer_join(log, &task.pid, task.sid, task.handle.await);
        }
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.tasks.lock().unwrap().is_empty()
    }
}

fn report_writer_join(
    log: &dyn LogSink,
    pid: &str,
    sid: u32,
    result: std::result::Result<(), tokio::task::JoinError>,
) {
    if let Err(error) = result {
        log.say(&format!(
            "recv: {pid}/{sid} blocking write task failed: {error}"
        ));
    }
}

/// Publishes the end of one admitted write. It runs on the normal return path
/// and on panic, so a poisoned lock or a panicking sink cannot leave `inflight`
/// permanently above zero and strand the stream. `WriterTasks` joins the
/// handle and reports the join error separately.
struct InflightGuard {
    inflight: Arc<AtomicI64>,
    end_seen: Arc<AtomicBool>,
    completion: Arc<crate::recv::CompletionGate>,
    tx: mpsc::UnboundedSender<Ev>,
    write_err: Arc<Mutex<Option<crate::recv::WriteFailure>>>,
    pid: String,
    sid: u32,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        // A panic is a failed write, not an acceptable hole: record it once so
        // the event loop refuses with a reason instead of finalizing (or
        // re-fetching forever). The lock is not unwrapped: the panic may have
        // poisoned it, and panicking again in a destructor would abort.
        if std::thread::panicking() {
            let mut slot = self.write_err.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_none() {
                *slot = Some(crate::recv::WriteFailure {
                    kind: None,
                    detail: "the blocking write task panicked".to_string(),
                });
            }
        }
        // SeqCst pairs with CompletionGate::file_end's store/load order so the
        // file-end and this last writer cannot both miss the other.
        let prev = self.inflight.fetch_sub(1, Ordering::SeqCst);
        if self.completion.last_writer(prev, &self.end_seen) {
            let _ = self.tx.send(Ev::MaybeComplete(self.pid.clone(), self.sid));
        }
    }
}

/// Test-only observation of the production cleanup order. The no-op in normal
/// builds keeps `finish` honest: tests assert what it actually awaits.
#[cfg(test)]
thread_local! {
    static CLEANUP_PHASES: std::cell::RefCell<Vec<&'static str>> =
        std::cell::RefCell::new(Vec::new());
}

#[cfg(test)]
fn note_cleanup_phase(phase: &'static str) {
    CLEANUP_PHASES.with(|phases| phases.borrow_mut().push(phase));
}

#[cfg(not(test))]
fn note_cleanup_phase(_phase: &'static str) {}

impl SyncTasks {
    async fn track_sync_task(&self, pid: String, sid: u32, task: SyncTask, log: &dyn LogSink) {
        let key = (pid, sid);
        // A live SID collision is rejected during admission. A finished entry
        // can remain until the next reap tick; join it before replacing it.
        // Remove into a binding so the guard drops before the await: a guard
        // held across `join().await` would make the whole receive dispatch
        // non-`Send` and is no longer needed once the task is taken.
        let previous = self.0.lock().unwrap().remove(&key);
        if let Some(previous) = previous {
            previous.cancel();
            report_sync_join(log, &key.0, key.1, previous.join(sync_join_deadline()).await);
        }
        self.0.lock().unwrap().insert(key, task);
    }

    async fn reap_sync_tasks(&self, log: &dyn LogSink) {
        let finished: Vec<_> = self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, task)| task.is_finished())
            .map(|(key, _)| key.clone())
            .collect();
        for (pid, sid) in finished {
            // Take the task out first; drop the guard before the await.
            let removed = self.0.lock().unwrap().remove(&(pid.clone(), sid));
            if let Some(task) = removed {
                report_sync_join(log, &pid, sid, task.join(sync_join_deadline()).await);
            }
        }
    }

    /// Cancel and join every served sync task for `pid`. Call this AFTER the
    /// peer's link is dropped: cancellation is only seen at a record boundary,
    /// and a task parked in a transport write is released by that link's
    /// close, not by the cancel. The joins share one [`crate::sync::SYNC_JOIN_BOUND`]
    /// deadline (the tasks run concurrently), and a task still running at the
    /// deadline is aborted, so this never wedges the event loop.
    async fn cancel_sync_for_pid(&self, pid: &str, log: &dyn LogSink) {
        let keys: Vec<_> = self
            .0
            .lock()
            .unwrap()
            .keys()
            .filter(|(task_pid, _)| task_pid == pid)
            .cloned()
            .collect();
        let mut joining = Vec::with_capacity(keys.len());
        for key in keys {
            let removed = self.0.lock().unwrap().remove(&key);
            if let Some(task) = removed {
                task.cancel();
                joining.push((key, task));
            }
        }
        let deadline = sync_join_deadline();
        for ((task_pid, sid), task) in joining {
            report_sync_join(log, &task_pid, sid, task.join(deadline).await);
        }
    }

    /// [`Self::cancel_sync_for_pid`] for a whole set of peers under ONE shared
    /// deadline: every task is cancelled first, then all are joined against
    /// the same [`crate::sync::SYNC_JOIN_BOUND`]. N revoked peers therefore
    /// hold the loop for at most one bound, not one bound each.
    async fn cancel_sync_for_pids(&self, pids: &[&str], log: &dyn LogSink) {
        let keys: Vec<_> = self
            .0
            .lock()
            .unwrap()
            .keys()
            .filter(|(task_pid, _)| pids.contains(&task_pid.as_str()))
            .cloned()
            .collect();
        let mut joining = Vec::with_capacity(keys.len());
        for key in keys {
            let removed = self.0.lock().unwrap().remove(&key);
            if let Some(task) = removed {
                task.cancel();
                joining.push((key, task));
            }
        }
        let deadline = sync_join_deadline();
        for ((task_pid, sid), task) in joining {
            report_sync_join(log, &task_pid, sid, task.join(deadline).await);
        }
    }

    async fn stop_sync_tasks(&self, log: &dyn LogSink) {
        let mut joining = std::mem::take(&mut *self.0.lock().unwrap())
            .into_iter()
            .collect::<Vec<_>>();
        for (_, task) in &joining {
            task.cancel();
        }
        let deadline = sync_join_deadline();
        for ((pid, sid), task) in joining.drain(..) {
            report_sync_join(log, &pid, sid, task.join(deadline).await);
        }
    }
}

/// One shared deadline for a batch of sync joins: the tasks were cancelled
/// together and run concurrently, so a batch waits at most one bound in total.
fn sync_join_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + crate::sync::SYNC_JOIN_BOUND
}

impl RecvCleanup {
    fn note_phase(&self, phase: &'static str) {
        note_cleanup_phase(phase);
        #[cfg(test)]
        {
            if let Some(trace) = &self.trace {
                trace.lock().unwrap().push(phase);
            }
        }
    }

    async fn finish(&mut self, log: &dyn LogSink) {
        // The stdin reader is an owned CLI resource when the adapter could
        // join it. A platform that cannot do so returns false and says so.
        self.stdin_outcome = match self.stdin.take() {
            None => crate::recv::ports::StdinOutcome::NotStarted,
            Some(mut stdin) => {
                stdin.stop();
                let outcome = stdin.join();
                match outcome {
                    crate::recv::ports::StdinOutcome::Detached(reason) => log.critical(&format!(
                        "recv: stdin reader detached: {reason}; cleanup continues but the reader may still live"
                    )),
                    crate::recv::ports::StdinOutcome::External(reason) => log.debug(&format!(
                        "recv: stdin uses the CLI process-lifetime reader: {reason}"
                    )),
                    _ => {}
                }
                outcome
            }
        };
        // The loop is intentionally no longer turning. Ask its stall observer
        // to stop before the (possibly slow) flush, so cleanup cannot be
        // reported as a live-loop stall. This is a best-effort one-second
        // join: a `Detached` outcome leaves the observer and its blocking
        // waiter alive (still holding the log sink) until they finish.
        let _ = self.watchdog.stop().await;
        self.note_phase("watchdog");
        // Writers admitted by Ev::Chunk are blocking OS writes, not aborted
        // tasks: join them before any by_sid entry is synced or drained. A
        // dispatch must not return (or report Stopped) while one is running.
        self.writers.join_all(log).await;
        self.note_phase("writers");
        // Close every link before joining the served sync tasks: a sync task
        // parked in a transport write sees its cancel only at a record
        // boundary, and only this close releases the write. Joining first
        // waited on that write forever. The joins are bounded as well.
        if let Some(conn) = &mut self.conn {
            conn.cancel_builds();
            conn.close_links_for_exit();
        }
        self.sync_tasks.stop_sync_tasks(log).await;
        self.note_phase("sync_tasks");
        // Joining aborted tasks ensures their listener futures are dropped
        // before we return.
        self.tasks.stop().await;
        self.note_phase("tasks");
        let had_state = self.state.is_some();
        if let Some(st) = &mut self.state {
            for h in st.parking.drain(..) {
                let _ = h.await;
            }
            crate::recv::files::flush_inflight(&mut st.by_sid).await;
        }
        if had_state {
            self.note_phase("flush");
        }
        tokio::task::yield_now().await;
        if let Some(sio) = self.signaling.take() {
            let _ = tokio::time::timeout(Duration::from_secs(1), sio.disconnect()).await;
        }
        self.conn.take();
        self.state.take();
    }
}

pub fn report_sync_join(log: &dyn LogSink, pid: &str, sid: u32, result: Result<(), String>) {
    match result {
        Ok(()) => {}
        Err(error) => log.say(&format!("sync: {pid}/{sid} ended: {error}")),
    }
}

/// Is this the peer a transfer's explicit consent names, for identity
/// settling purposes? A pair-trusted link is consent by construction (its MAC
/// proved the paired device); a code send names its ceremony peer, on the
/// exact session and transport the ceremony confirmed
/// (`Conn::holds_code_authority`); a room send is consented by -y or a daemon,
/// which accepts every offer it receives.
pub(crate) async fn consented_identity_peer(
    conn: &Conn,
    pid: &str,
    recv_code_path: bool,
    recv_pake_done: bool,
    yes: bool,
    daemon: bool,
) -> bool {
    if conn.link(pid).is_some_and(|l| l.trusted) {
        return true;
    }
    if recv_code_path {
        recv_pake_done && conn.holds_code_authority(pid).await
    } else {
        // A room with -y / a daemon accepts every offer it consents to, so
        // each such link settles its own identity; no single active slot is
        // required to decide which peer the consent names.
        yes || daemon
    }
}

/// A code receive's transfer events are bound to the code-authorized link. Pure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodeStreamAction {
    Continue,
    Ignore,
    /// End the transfer: release the peer's in-flight streams.
    Retire,
}

/// The transfer event a code receive is deciding for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodeStreamEvent {
    Ready,
    Chunk,
    FileEnd,
    Completion,
    Cancel,
}

impl CodeStreamEvent {
    fn label(self) -> &'static str {
        match self {
            Self::Ready => "a ready channel",
            Self::Chunk => "a chunk",
            Self::FileEnd => "file-end",
            Self::Completion => "a completion",
            Self::Cancel => "file-cancel",
        }
    }
}

fn code_stream_action(
    recv_code_path: bool,
    recv_pake_done: bool,
    code_peer: bool,
    continuation: Option<CodeContinuation>,
    event: CodeStreamEvent,
) -> CodeStreamAction {
    if !recv_code_path {
        return CodeStreamAction::Continue;
    }
    if !recv_pake_done {
        return CodeStreamAction::Ignore;
    }
    match continuation {
        Some(CodeContinuation::Holds) => CodeStreamAction::Continue,
        Some(CodeContinuation::Lost) if code_peer => CodeStreamAction::Retire,
        // A completion finishes bytes already written; it needs no link.
        Some(CodeContinuation::NoLink) if code_peer && event == CodeStreamEvent::Completion => {
            CodeStreamAction::Continue
        }
        _ => CodeStreamAction::Ignore,
    }
}

/// Remove and return `pid`'s in-flight streams.
fn take_streams_of<V>(by_sid: &mut HashMap<(String, u32), V>, pid: &str) -> Vec<V> {
    let keys: Vec<(String, u32)> = by_sid.keys().filter(|(p, _)| p == pid).cloned().collect();
    keys.into_iter().filter_map(|k| by_sid.remove(&k)).collect()
}

const CODE_LINK_REBUILT_RECV: &str = "transfer stopped: the connection to the sender was rebuilt after the code was confirmed, so nothing more is accepted on this code. Any partial file is kept; ask for a FRESH code.";

/// `Ok(true)`: act on the event. `Ok(false)`: ignore it. `Err`: the transfer
/// ends; `pid`'s streams are flushed to their `.part` (kept) and released.
async fn apply_code_stream_action(
    action: CodeStreamAction,
    by_sid: &mut HashMap<(String, u32), IncomingFile>,
    pid: &str,
    log: &dyn LogSink,
    event: CodeStreamEvent,
) -> Result<bool> {
    match action {
        CodeStreamAction::Continue => Ok(true),
        CodeStreamAction::Ignore => {
            log.debug(&format!(
                "recv: ignoring {} from {pid}: not on the code's confirmed link",
                event.label()
            ));
            Ok(false)
        }
        CodeStreamAction::Retire => {
            for inc in take_streams_of(by_sid, pid) {
                let f = inc.file.clone();
                let _ = crate::sim_rt::run_blocking(move || {
                    let _ = f.sync_all();
                })
                .await;
                log.debug(&format!(
                    "{}: kept at {}",
                    inc.name,
                    crate::present::human(inc.received.load(Ordering::Relaxed))
                ));
            }
            log.critical(&log.paint(Tone::Warn, CODE_LINK_REBUILT_RECV));
            Err(anyhow!(CODE_LINK_REBUILT_RECV))
        }
    }
}

/// Code path: decide and apply [`code_stream_action`] for `pid`'s current link.
#[allow(clippy::too_many_arguments)]
async fn admit_code_stream_event(
    conn: &Conn,
    cache: &mut CodeAuthorityCache,
    recv_code_path: bool,
    recv_pake_done: bool,
    pid: &str,
    by_sid: &mut HashMap<(String, u32), IncomingFile>,
    log: &dyn LogSink,
    event: CodeStreamEvent,
) -> Result<bool> {
    if !recv_code_path {
        return Ok(true);
    }
    let code_peer = conn.code_session.as_ref().is_some_and(|s| s.sid() == pid);
    let continuation = if recv_pake_done {
        Some(conn.code_continuation(pid, cache).await)
    } else {
        None
    };
    let action = code_stream_action(recv_code_path, recv_pake_done, code_peer, continuation, event);
    apply_code_stream_action(action, by_sid, pid, log, event).await
}

async fn recv_run(
    server: &str,
    mut code: Option<String>,
    mut dir: PathBuf,
    yes: bool,
    room: Option<String>,
    to: Option<String>,
    keep_open: bool,
    // Wait at most this long for anything to arrive; None (or 0) waits without
    // limit. A deadline that passes with nothing received exits 6, so a script
    // can tell "nobody came" from "the transfer failed".
    timeout: Option<u64>,
    // Optional content pin for a one-shot CI receive. The sender's advertised
    // digest must match this before we accept; the normal receive path then
    // verifies the bytes against that digest before acknowledging completion.
    expect_sha256: Option<String>,
    relay: bool,
    remember: Option<String>,
    daemon: bool,
    output: Option<String>,
    mut shell_policy: ShellPolicy,
    // M-1: optional non-root account the web-shell/ssh PTY is dropped to. `None`
    // means the PTY runs as the up-process user (documented root risk).
    mut shell_user: Option<String>,
    no_proxy_fallback: bool,
    // Configuration and discovery state bound to this daemon's config root.
    // Every signaling/config/ICE path below uses this same instance.
    transport_context: filament_transport::TransportContext,
    // Where this loop says what it is doing. The CLI hands it the terminal
    // sink; a caller with no terminal hands it `NoLog` and every line below
    // still formats, but nothing is printed.
    log: Arc<dyn LogSink>,
    // The machine's own facts (settings, the config dir, the keystore, the
    // filesystem). The CLI hands it `CliHost`; a caller with no host hands it
    // `NoHost` and every read resolves to the inert default.
    host: Arc<dyn HostServices>,
    mut ports: RecvPorts,
    report: RecvReport,
    stop: &crate::driver::Cancellation,
    readiness: &crate::driver::Readiness,
    cleanup: &mut RecvCleanup,
) -> Result<()> {
    cleanup.watchdog = crate::recv::lifecycle::LoopWatchdog::with_stall(ports.env.loop_stall_secs)
        .with_exit(ports.env.stall_exit.clone());
    validate_expect_sha256(expect_sha256.as_deref())?;
    let opened_flow = !daemon
        && ports.env.interactive_allowed
        && (code.is_none() || ports.env.interactive_requested);
    let to_stdout = output.as_deref() == Some("-");
    // Daemon start: idempotently heal the owner's self genesis cap header.
    // Identities created before this seeding existed have no header; seeding
    // only at `identity init` would grandfather-trap them into permanent
    // Unprovisioned. Healing on every daemon start makes old identities correct
    // on next `up` and new ones born correct. Tautological; widens nothing.
    if daemon {
        if let Some(uk) = host.user_key() {
            if host.ensure_self_genesis_header(&uk) {
                log.debug("seeded owner self genesis capability header");
            }
        }
    }
    // INTERACTIVE GATE (CLI `recv` only, never the daemon/`up`). With no code,
    // offer: type a code to connect to a specific person, or press Enter on an
    // empty buffer to use the local network (today's default). When the gate is
    // closed we fall straight through to the auto-room default below.
    // An explicit --room (or --to) already says where to meet: asking for a
    // code there contradicted the flag the user typed.
    if !daemon && code.is_none() && room.is_none() && to.is_none() && ports.env.interactive_allowed
    {
        log.say(&log.paint(
            Tone::Dim,
            "  enter a code to connect to a specific person, or press enter to use the local network",
        ));
        match ports.prompt.ask_code("  receive / code  ") {
            Ok(Some(c)) => code = Some(c),
            Ok(None) => { /* fall through to the local-network auto room */ }
            // Ctrl-C is an interrupt, not a choice: the CLI adapter maps the
            // cancelled dispatch to its signal exit (130).
            Err(e) if e.to_string() == "interrupted" => {
                stop.cancel();
                return std::future::pending().await;
            }
            Err(e) => return Err(e),
        }
    }
    if opened_flow {
        log.say("");
        log.say(&format!("  {}", log.paint(Tone::Brand, "RECEIVE")));
        log.say(&format!(
            "  from     {}",
            to.as_deref().unwrap_or(if code.is_some() {
                "holder of this one-time code"
            } else {
                "nearby sender"
            })
        ));
        log.say(&format!(
            "  into     {}",
            if to_stdout {
                "stdout".to_string()
            } else {
                dir.display().to_string()
            }
        ));
        log.say("  verify   whole-file hash before final placement");
        log.say(&format!(
            "  consent  {}",
            if yes {
                "accept matching offers"
            } else {
                "ask before each offer"
            }
        ));
        let mut replay = vec!["tunlion".to_string(), "receive".to_string()];
        if let Some(code) = code.as_deref() {
            replay.push(command_arg(code));
        }
        replay.extend(["--dir".to_string(), command_arg(&dir.display().to_string())]);
        if yes {
            replay.push("--yes".to_string());
        }
        log.say(&format!("  command  {}", replay.join(" ")));
        let confirmation = ports
            .prompt
            .line("\n  Press Enter to wait, or type cancel: ")?;
        if confirmation.eq_ignore_ascii_case("cancel") {
            bail!("cancelled");
        }
    }
    // L1-a unification: a transfer code and a pairing code now have the SAME
    // shape (`words-NNNN`) and run the SAME ephemeral SPAKE2 ceremony, the verb
    // (`recv` vs `pair`) decides whether the agreed secret is discarded or kept.
    // So `recv` no longer redirects a 4-digit code away (the old width-based
    // hint is obsolete); any well-formed code is a valid claim here.
    // `-o -` writes nothing to a directory, so it neither creates nor sweeps
    // one: a receive to stdout from a directory this user cannot write (`/`,
    // a job dir) must not depend on it, nor delete partials it finds there.
    if !to_stdout {
        // Owner-only: peers write here (the host's create_inbox_dir).
        host.create_inbox_dir(&dir)
            .with_context(|| format!("creating {}", dir.display()))?;
        // Interrupted transfers' partials wait PARTIAL_TTL_SECS for a resume, then go.
        crate::recv::files::expire_partials_and_say(&dir, log.as_ref());
    }
    let my_uid = ports.env.uid.clone();
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    // P2 (GAP-2): `mut` so the long-lived acceptor's outer reconnect loop can
    // swap in a freshly-dialed signaling client after a drop (see below). The
    // short-lived `recv`/`send` paths never reconnect, they re-invoke fresh,
    // so this is only exercised by the daemon (`up`/`up --dir`).
    // The daemon waits for the network instead of exiting (see
    // `connect_signaling_patiently`); a one-shot receive still fails fast.
    // Local discovery (docs/protocol/local-discovery.md): with it on, the
    // daemon does not wait for the server. It serves paired devices on any
    // shared or private network meanwhile, and the self-heal loop below keeps
    // re-dialing the server without blocking anything.
    let lan_on = daemon && filament_transport::lan::enabled(&transport_context);
    let mut start_offline = false;
    let mut sio = if lan_on {
        if !(server.starts_with("http://") || server.starts_with("https://")) {
            anyhow::bail!("--server must be an http:// or https:// URL, got '{server}'");
        }
        match tokio::time::timeout(Duration::from_secs(4), net::connect_signaling(&transport_context, server, tx.clone())).await {
            Ok(Ok(c)) => c,
            other => {
                let why = match other {
                    Ok(Err(e)) => format!("{e:#}"),
                    _ => "no answer in 4s".to_string(),
                };
                log.say(&format!(
                    "  {} waiting for network: can't reach the tunlion server yet; retrying, and serving paired devices on the local network meanwhile",
                    log.paint(Tone::Warn, "!")
                ));
                log.debug(&format!("  signaling connect failed at start: {why}"));
                start_offline = true;
                #[cfg(feature = "sim")]
                if transport_context.signaling_connector().is_some() {
                    filament_signal::Client::offline_sim()
                } else {
                    filament_signal::Client::offline().await?
                }
                #[cfg(not(feature = "sim"))]
                filament_signal::Client::offline().await?
            }
        }
    } else if daemon {
        crate::recv::events::connect_signaling_patiently(
            &transport_context,
            server,
            tx.clone(),
            log.as_ref(),
        )
        .await?
    } else {
        net::connect_signaling(&transport_context, server, tx.clone()).await?
    };
    cleanup.signaling = Some(sio.clone());

    let mut paired = code.is_some();
    // Set when the sender cancels a transfer because it could not read its own
    // source (`file-cancel`). A one-shot receive then ends saying so, instead of
    // holding the line for a sender that has already given up.
    let mut sender_cancelled: Option<String> = None;
    // For the give-up message: a code works once, so "re-run with the code"
    // can never resume anything, and only the partials THIS receive started
    // are ours to report (or to clean up when they hold nothing).
    let code_claimed = code.is_some();
    let mut session_parts: Vec<crate::recv::transfer_truth::SessionPart> = Vec::new();
    // C24: at most one typed claim in flight, a second typed code while one
    // is pending was silently dropped in live use; now it queues a message.
    let mut claim_in_flight = false;
    // The listening room, released while a typed claim is in flight (see
    // `Session::release_room_for_claim`) and restored if the claim fails.
    let mut claim_held_room: Option<String> = None;
    // C29's in-session pairing ceremony (a code typed into, or minted by, the
    // interactive `up` console) is GONE. It claimed a v1 code (`pair-claim`
    // without `v:2`) and then handed a fresh pair secret over a DataChannel
    // whose DTLS fingerprints the signaling server chose, so a malicious
    // server could MITM it and keep the secret. Pairing from the console now
    // points at `tunlion add` / `tunlion join`, which run the SPAKE2 ceremony.
    // Receive-side transfer/consent state, grouped out of this function's locals
    // (still a plain local; no handler extraction yet). See `RecvState`.
    let sync_tasks = cleanup.sync_tasks.clone();
    // The invocation's writer handles live in RecvCleanup (so cancellation
    // cannot lose them); the loop reaps finished ones and `finish` joins the
    // rest before flushing by_sid.
    let writer_tasks = cleanup.writers.clone();
    let st = cleanup.state.insert(RecvState {
        by_sid: HashMap::new(),
        completing: HashMap::new(),
        verify_fails: HashMap::new(),
        completed: 0usize,
        ever_received: false,
        pending: Default::default(),
        pending_proven: Arc::new(Mutex::new(HashMap::new())),
        question_open: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        question_shown: Instant::now(),
        recv_pending_offers: HashMap::new(),
        recv_cers: HashMap::new(),
        recv_deadlines: HashMap::new(),
        parking: Vec::new(),
    });
    let mut devices = host.devices_load(); // channel -> identity lookup for proofs
                                           // C30: the convergent session repairs whatever the one-shot emits below
                                           // lose, room membership, channel subscriptions, the lease. The emits
                                           // stay as the fast path (and old-server compat); the session is truth.
    let mut sess = Session::new(&ports.env.display_name, &my_uid);
    // A one-shot `receive <code>` meets exactly one peer: whoever holds the
    // code. Subscribing it to every known device's channel (and the fleet's)
    // dialed whichever of them was online: the lab saw "known device 'w2-a'
    // appeared, connecting" during a receive from the unrelated w1-a, and then
    // that second link on the roster line under its raw signaling id.
    let code_only = code.is_some() && !daemon;
    if !code_only {
        // Fleet auto-mesh: one more meeting point, where devices certified by the
        // SAME owner key find each other with no pairwise pairing. Presence there
        // authorizes NOTHING; admission runs on the certificate. See cli/src/fleet.rs
        // and docs/design-fleet-automesh.md. `subscription_order` keeps it inside
        // the server's channel cap at any device count, after the device channels
        // that fit, so a paired device is announced on its own channel first.
        let fleet = if cfg!(feature = "fleet") {
            ports.identity.fleet_channel()
        } else {
            None
        };
        sess.channels = crate::session::subscription_order(
            None,
            fleet,
            devices.iter().map(|(_, s)| host.channel_of(s)),
        );
    }
    // L1-a: the ephemeral SPAKE2 ceremony for a `recv <code>` claim. The typed
    // code is split CLIENT-SIDE; only the numeric nameplate is sent (pair-claim
    // {nameplate, v:2}). The words feed SPAKE2 and never reach the server. After
    // mutual auth the agreed secret is DISCARDED (transfer never persists it).
    //
    // PER-PEER ceremonies (shared-auto-room fix): the receiver joins the sender's
    // room, which (for a `send --code`) is the sender's AUTO room, shared with any
    // other local peers sitting in it. We therefore CANNOT latch onto the first
    // peer that appears: an unrelated decoy must not be allowed to consume our one
    // ceremony, run it to the budget, and bail the whole receive. Instead we run
    // an INDEPENDENT ephemeral ceremony per candidate peer, each built from the
    // SAME claimed code (words + nameplate). The FIRST peer whose ceremony agrees
    // K and verifies the confirm MAC becomes the authenticated sender; from then
    // on we accept file-offers ONLY from that peer. A peer whose ceremony fails
    // (wrong words) or whose per-peer budget expires is dropped INDIVIDUALLY and
    // never bails the receive. Only an OVERALL deadline with NO peer authenticated
    // fails the whole `recv` (so a genuinely absent/old sender still fails loudly
    // rather than hanging). `recv_code_path` is the "this is a code claim" sentinel
    // (was `recv_cer.is_some()`); `recv_pake_template` mints each per-peer ceremony.
    let recv_code_path = code.is_some();
    let recv_pake_template: Option<(String, String)>; // (words, nameplate)
                                                      // Identity: receiver-generated nonce challenges for introduce path (0x02), single-use, session-scoped, erased after verification, distinct per concurrent session
                                                      // Map peer_id -> (nonce, timestamp, receiver_device_pub)
    let mut identity_nonces: HashMap<String, ([u8; 32], Instant, [u8; 32])> = HashMap::new();
    let mut recv_pending_direct: HashMap<
        String,
        (Vec<String>, Option<String>, Option<String>, u8),
    > = HashMap::new();
    // #161: first-offer hold start times per peer. On the typed-code path the
    // buffered offer is replayed at PAKE confirm, BEFORE DirectReady issues the
    // 0x02 identity challenge, so the first offer always arrives with identity
    // unresolved. The offer is held (re-injected) while identity resolution is
    // pending, bounded by RECV_IDENTITY_HOLD_DEADLINE from first sight so a
    // ceremony that never resolves cannot wedge the transfer.
    let mut recv_identity_hold: HashMap<String, filament_transport::clock::Instant> = HashMap::new();
    // Last time the held identity challenge was re-sent. The first copy can
    // race the peer's control channel becoming ready (measured on a room
    // transfer: the challenge was issued at ChannelReady but the sender had not
    // installed the link yet), and a lost challenge must not turn into a
    // fail-closed refusal. Re-sending the SAME nonce is idempotent.
    let mut recv_identity_resent: HashMap<String, filament_transport::clock::Instant> = HashMap::new();
    // #161: how long the offer waits for identity to resolve before deciding.
    // Identity resolution normally settles in well under a second on a working
    // link; the window exists so a revoked device's cert (which resolves via
    // the challenge) reaches the gate's absolute Deny before the offer is
    // decided. A peer whose identity does not resolve within the window is
    // decided by the normal gate, which is the documented residual - see
    // PROVEN_CHALLENGE_DEADLINE, which must stay in lockstep with this so the
    // challenge's entry does not expire and let a re-issue clobber the nonce.
    const RECV_IDENTITY_HOLD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);
    let mut recv_pake_done = code.is_none(); // only the code path runs the PAKE
    // Said once: the confirmed sender's link was rebuilt, so this code covers
    // nothing on it any more (see `Conn::holds_code_authority`).
    let mut recv_code_rebuilt_said = false;
    // See `Conn::code_continuation`.
    let mut code_authority_cache = CodeAuthorityCache::default();
    let recv_pake_budget = ports.env.pair_grace;
    // Overall bound: once we are matched into the sender's room, SOMEONE must
    // authenticate within this window or the whole `recv` fails loudly. Per-peer
    // budgets only drop individual mis-latch candidates; this is the backstop for
    // a genuinely absent / old sender. Armed on the first candidate channel.
    let mut recv_pake_overall_deadline: Option<Instant> = None;
    // Did ANY peer send PAKE traffic? A peer that runs a ceremony is a current
    // build, so the "older version" message is only true when none did.
    let mut recv_pake_heard = false;
    // Memory bound: a crowded room cannot blow us up. We mint at most this many
    // concurrent candidate ceremonies; further candidates are ignored (the real
    // sender is, in practice, among the first to share the room with the claimer).
    const RECV_MAX_CANDIDATES: usize = 8;
    // #211: the control socket must be ACCEPTING before "tunlion up" is printed.
    // A sibling `mint` can race the bind and silently fail to arm otherwise.
    // Create the control channel here (before the banner) and spawn the server
    // with a readiness signal the banner awaits. `ctl_tx` is held for the loop's
    // life so `ctl_rx` stays open (recv pends, never spins) even when we are not
    // the daemon and `serve` was not spawned.
    let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel::<Req>();
    let mut ctl_ready: Option<tokio::sync::oneshot::Receiver<()>> = None;
    #[cfg(unix)]
    {
        let elected = if daemon { ports.daemon.daemon_alive() } else { None };
        if daemon && elected != Some(ports.env.pid) {
            // Not silent: a daemon that does not serve its control socket
            // makes every local command say "no local daemon" while it is
            // plainly running. This branch once fired for the elected daemon
            // itself (a misread of /proc/locks), and only the missing socket
            // showed it.
            log.critical(&format!(
                "tunlion: this daemon (pid {}) is not the one this config's pidfile and lock name ({}),                  so it does not serve the control socket; local commands will not reach it",
                ports.env.pid,
                elected.map_or_else(|| "none".to_string(), |p| format!("pid {p}"))
            ));
        }
        if daemon && elected == Some(ports.env.pid) {
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
            ctl_ready = Some(ready_rx);
            let ctl_tx = ctl_tx.clone();
            let log = log.clone();
            let host = host.clone();
            cleanup.tasks.push(tokio::spawn(async move {
                if let Err(e) = host.serve_control(ctl_tx, Some(ready_tx)).await {
                    // LOUD, not trace. Without the control socket every
                    // daemon-backed feature degrades silently -- warm links,
                    // `requests`, instant invitations -- and other commands then
                    // report things that are false, such as "daemon not running"
                    // while this daemon is plainly up. The common real cause is
                    // a socket path longer than the kernel allows (108 bytes on
                    // Linux, 104 on macOS), e.g. a deep TUNLION_CONFIG_DIR or a
                    // CI/macOS temp directory; found by a first-time-user test
                    // whose sandbox path was 110 bytes.
                    //
                    // FATAL now, not a log line: the startup below waits on the
                    // readiness signal this task drops, and stops the daemon with
                    // this reason. A daemon nobody can talk to is not "up".
                    log.critical(&format!(
                        "tunlion: control socket unavailable: {e}\n  \
                         without it, `status`, `set`, warm links, `tunlion requests` and \
                         instant invitations cannot reach this daemon, so it will not start"
                    ));
                }
            }));
        }
    }
    #[cfg(not(unix))]
    let _ = &ctl_tx;
    match &code {
        Some(c) => {
            // Split the typed code into (nameplate, words); send ONLY the
            // nameplate. The words become the SPAKE2 password held locally.
            let normalized = filament_pair::norm_code(c);
            let (np, pw) = filament_pair::split_code(&normalized);
            if pw.is_empty() || np.is_empty() {
                bail!("that code doesn't look right, expected something like brave-otter-371");
            }
            // Held to mint a fresh per-peer ceremony for each candidate. The words
            // live ONLY here and inside each Ceremony's SPAKE2 state; never sent.
            recv_pake_template = Some((pw.clone(), np.clone()));
            sio.emit("pair-claim", json!({ "nameplate": np, "v": 2 }))
                .await
                .ok();
        }
        None if daemon => {
            recv_pake_template = None; // no code claim, no ephemeral PAKE
                                       // C19: the daemon joins NO room. Presence-channel subscriptions
                                       // only, strangers can't see it, probe it, or offer to it.
                                       // Enrollment rendezvous: subscribe to enroll_channel(owner_pub)
                                       // when armed (outstanding non-expired auth key). Channel-based
                                       // (not room) because the server supports 1 room/socket and we
                                       // need the solo room for known-device discovery.
            let solo = format!("up-{}", fresh_secret());
            sess.room = Some(solo.clone());
            sess.emit(
                &sio,
                "join",
                json!({ "room": solo, "name": ports.env.display_name, "uid": my_uid }),
            )
            .await;
            // #211: the banner means SERVING, not "process started". Wait
            // (bounded) for the control socket to accept before announcing up;
            // a sibling `mint` that arms right after this line must not race a
            // socket that is not listening yet.
            if let Some(ready) = ctl_ready.take() {
                // Both a dropped sender and timeout fail startup. Neither is
                // evidence that the control socket is accepting requests.
                if let Err(reason) =
                    crate::recv::lifecycle::control_ready(ready, Duration::from_secs(5)).await
                {
                    bail!(
                        "the control socket {} could not be created ({reason:?}); the daemon is not starting",
                        host.control_sock_path()
                            .map_or_else(|| "<none>".to_string(), |p| p.display().to_string())
                    );
                }
            }
            if ports.identity.is_armed() {
                log.debug("enrollment armed: ephemeral devices may enroll");
            } else {
                log.debug("enrollment closed (no armed keys: mint or arm an auth-key to open)");
            }
            let enroll = if ports.identity.is_armed() {
                host.user_key()
                    .map(|uk| ports.identity.enroll_channel(&uk.public_key_bytes()))
            } else {
                None
            };
            // Fleet auto-mesh: the meeting point for same-owner devices goes in
            // the SAME list, because this is the subscribe the daemon actually
            // emits. (It rebuilds `c` from scratch and then overwrites
            // sess.channels, so anything pushed onto sess.channels before this
            // point is discarded.) Presence here authorizes nothing; admission
            // runs on the certificate. See cli/src/fleet.rs.
            let fleet = if cfg!(feature = "fleet") {
                ports.identity.fleet_channel()
            } else {
                None
            };
            // Enrollment and fleet FIRST: the server keeps only the first
            // SIGNALING_MAX_CHANNELS entries, and with 64+ devices listed
            // ahead of them no new device could ever enroll.
            let c = crate::session::subscription_order(
                enroll,
                fleet,
                devices.iter().map(|(_, s)| host.channel_of(s)),
            );
            sess.emit(&sio, "subscribe", json!({ "channels": c })).await;
            sess.channels = c;
            log.say(&format!(
                "  {} tunlion up, {} known device{} {} {}",
                log.paint(Tone::Brand, "●"),
                devices.len(),
                if devices.len() == 1 { "" } else { "s" },
                log.glyph_arrow(),
                log.paint(Tone::Bold, &dir.display().to_string()),
            ));
            log.say(&log.paint(
                Tone::Dim,
                "  trusted devices only · invisible to strangers · Ctrl-C or `tunlion down` to stop",
            ));
            // C29: this is a SESSION, like a browser tab, pairing and petname
            // management happen right here.
            if ports.env.interactive_terminal {
                log.say(&log.paint(
                    Tone::Dim,
                    "  type a code to pair a new device · `pair` mints one · `devices` · `forget <name>`",
                ));
            }
        }
        None => {
            recv_pake_template = None; // local-network listen, no ephemeral PAKE
            let room = match &room {
                Some(r) => r.clone(),
                None => net::fetch_auto_room(&transport_context, server).await?,
            };
            // C22: proactive affordance, tell the user what they CAN do,
            // cargo-style gutter, before they have to guess.
            log.say(&format!(
                "  {} listening, same-network devices appear automatically  {}",
                log.paint(Tone::Brand, "●"),
                log.paint(Tone::Dim, &format!("(room {room} · dir {})", dir.display())),
            ));
            log.say(&log.paint(
                Tone::Dim,
                "  have a code? just type it here (like brave-otter-123) and press Enter",
            ));
            sess.room = Some(room.clone());
            sess.emit(
                &sio,
                "join",
                json!({ "room": room, "name": ports.env.display_name, "uid": my_uid }),
            )
            .await;
            // C12: announce on every known device's presence channel
            if !devices.is_empty() {
                let chans: Vec<String> = devices.iter().map(|(_, s)| host.channel_of(s)).collect();
                log.say(&format!("watching for {} known device(s)", devices.len()));
                sess.emit(&sio, "subscribe", json!({ "channels": chans }))
                    .await;
            }
        }
    }

    // L2 acceptor posture (computed here so it also gates the direct-QUIC path).
    // OFF unless TUNLION_L2=1 (opt-in) OR an active `up --shell` policy turns it
    // on (you can't ssh in without the acceptor). See its second use below.
    // L2/shell is ON when: an `--shell`/`--shell-only` policy turns it on, the
    // TUNLION_L2 opt-in is set, OR any known device has been `grant`ed shell (so
    // `tunlion grant <dev> shell` works on a plain `up` without restarting with a
    // flag, matching what the grant command tells the user). The per-device gate
    // below still denies every non-granted device, so this never widens access.
    // The launch posture (`--shell`/`--shell-only`, TUNLION_L2) is fixed for
    // the daemon's life: it is what `--i-know` was checked against, so a live
    // `set shell on` must not widen it past that gate. The GRANT half is not
    // fixed: it is recomputed at the top of every loop iteration below.
    let l2_launch = shell_policy.enables_l2() || ports.env.l2_forced;
    let mut l2_enabled = l2_launch || ports.store.any_shell_grant();

    let mut conn = cleanup.conn.insert(
        Conn::for_command(
            transport_context.clone(),
            server,
            sio.clone(),
            tx.clone(),
            my_uid.clone(),
            relay, // relay_only
            to,    // to_filter
            // P3 (GAP-3): the `up`/`up --shell` daemon acceptor is the canonical
            // long-lived / interactive session, so warm redundancy defaults ON for it
            // (a one-shot `recv` keeps daemon=false -> OFF).
            daemon, // warm_standby default
            // rung-1 direct-QUIC: take it when the env gate is set, when this is an
            // L2/ssh acceptor, OR when this is the long-lived `up` daemon. Any acceptor
            // MUST answer the initiator's transport-offer (direct-QUIC over the
            // reachable host candidate, e.g. Tailscale) rather than build a colliding
            // WebRTC peer (glare). For `up --shell` this kills the `tunlion shell --ssh`
            // "stuck while connecting" failure; for a plain `up` it kills the up<->up
            // glare/supersede churn (two known daemons each racing to be the WebRTC
            // initiator). See `direct_ok_for`. One-shot send/recv/pair (daemon=false)
            // are unaffected and keep their WebRTC default.
            ports.env.direct_ok,
            log.clone(),
            host.clone(),
        )
        // The CLI's terminal: sticky line, waiting questions, transfer bars, OSC 52
        // and the raw-mode echo. The loop drives them through `Presentation` so the
        // same body runs with no screen at all (a library consumer, a journal).
        .with_presentation(ports.present.clone()),
    );
    if lan_on {
        let keys_host = host.clone();
        let keys: std::sync::Arc<dyn Fn() -> Vec<filament_transport::lan::LanKey> + Send + Sync> =
            std::sync::Arc::new(move || crate::lan_glue::keys(keys_host.as_ref()));
        let opts = filament_transport::lan::Options { serve: true, skip: filament_transport::lan::skip(&transport_context), ..Default::default() };
        match filament_transport::lan::LanService::start(&host.config_dir(), opts, keys, None, None, tx.clone()).await {
            Ok(svc) => conn.lan = Some(svc),
            Err(e) => log.say(&log.paint(Tone::Warn, &format!("  local discovery off: {e:#}"))),
        }
    }
    let lan_started = Instant::now();
    let mut last_lan_dial: Option<Instant> = None;
    // WARM-HOLD: load configured warm-peers at daemon startup
    if daemon {
        conn.load_warm_peers_config();
    }
    // Signal listeners belong to the outer CLI adapter, active during startup
    // too. Cancellation is out of band from this invocation's event queue.
    // C29: the stdin owner also runs for an INTERACTIVE daemon (a terminal-
    // attached `tunlion up` is a session); `up --install` under systemd has
    // no tty, so headless daemons stay stdin-free.
    let interactive = !daemon || ports.env.interactive_terminal;
    let _tty_guard = if interactive && ports.env.interactive_terminal {
        ports.prompt.enter_raw_mode()
    } else {
        None
    };
    if interactive {
        cleanup.stdin =
            ports
                .prompt
                .spawn_stdin(tx.clone(), st.question_open.clone(), conn.present.clone());
    }
    // L3 (serve_tun mesh): the up daemon opens a TUN and routes IP packets across
    // its peer links when `tun-addr` is set. `auto` (recommended) derives a stable,
    // self-certifying overlay address from this device's Ed25519 overlay key; peers
    // learn+trust it via a signed `l3-announce` (below). A manual CIDR is the
    // advanced/PSK case (no announce). Off otherwise; Linux-only.
    // `l3_seen`: last announce received per pid, replayed once a datagram-capable
    // transport is installed, so a hello that races ahead of the link is not lost
    // (review fix #3).
    #[cfg(feature = "mesh")]
    let mut l3_seen: HashMap<String, Announce> = HashMap::new();
    // The live state published to siblings. `ready` is set only from the Ok arm
    // of `l3_start`, i.e. only when there is a real endpoint to bind/dial.
    #[cfg(feature = "mesh")]
    let mut l3_status = L3Status::down("none", "L3 has not started");
    #[cfg(not(feature = "mesh"))]
    let l3: Option<std::sync::Arc<dyn MeshTunnel>> = None;
    #[cfg(feature = "mesh")]
    let l3: Option<std::sync::Arc<dyn MeshTunnel>> = if daemon {
        match host.settings_get_str("tun-addr") {
            Some(setting) => {
                let (cidr, identity) = if setting == "auto" {
                    match host.overlay_identity() {
                        Ok(id) => (format!("{}/128", id.addr()), Some(id)),
                        Err(e) => {
                            log.say(&log.paint(Tone::Warn, &format!("  L3 disabled: {e}")));
                            l3_status = L3Status::down("none", e.to_string());
                            (String::new(), None)
                        }
                    }
                } else {
                    (setting.clone(), None) // manual/PSK address, no crypto announce
                };
                if cidr.is_empty() {
                    None
                } else {
                    // Endpoint selection: `l3-mode` setting (kernel|userspace|auto),
                    // default Auto; TUNLION_L3_USERSPACE / `up --userspace` force
                    // userspace (handled inside L3::start via the env).
                    let mode = match host.settings_get_str("l3-mode").as_deref() {
                        Some("kernel") => L3Mode::Kernel,
                        Some("userspace") => L3Mode::Userspace,
                        _ => L3Mode::Auto,
                    };
                    // Publish `starting` BEFORE the endpoint is created. A slow
                    // TUN/Wintun/netstack start otherwise leaves siblings reading
                    // the old `down` (or a stale record) and calling an address
                    // unusable. Only the Ok arm below may turn this into `ready`.
                    l3_status = {
                        let mut report = |text: &str| host.l3_state_report(text);
                        l3_start_begin(mode, &mut report)
                    };
                    match host.l3_start(&cidr, 1280, identity, mode) {
                        Ok(m) => {
                            l3_status = L3Status::ready(l3_mode_word(m.is_userspace()))
                                .with_v4_problem(m.native_v4_problem());
                            if let Ok(text) = serde_json::to_string(&l3_status) {
                                host.l3_state_report(&text);
                            }
                            let addr = m.my_addr().map(|a| a.to_string()).unwrap_or(cidr);

                            // Subnet router: if this machine offers prefixes, make
                            // the kernel actually carry them. Only in kernel-TUN
                            // mode, because userspace has no kernel route to
                            // forward FROM, and saying "routing" while forwarding
                            // nothing is the failure this whole module is written
                            // against.
                            // Same reader the announce paths use, so what the
                            // kernel is told to forward and what the wire
                            // advertises cannot diverge.
                            let advertised: Vec<String> = advertised_prefixes(
                                host.settings_get_str("advertise-routes").as_deref(),
                            );
                            if !advertised.is_empty() {
                                if m.is_userspace() {
                                    log.say(&log.paint(
                                        Tone::Warn,
                                        &format!(
                                            "  advertise-routes is set ({}) but L3 is in userspace mode; a subnet router needs the kernel TUN, so nothing is being carried",
                                            advertised.join(", ")
                                        ),
                                    ));
                                } else {
                                    let snat = host.settings_get_bool("route-snat");
                                    match ports.daemon.subnet_enable(IFNAME, &advertised, snat) {
                                        Ok(_applied) => log.say(&format!(
                                            "  {} carrying {} for peers{}",
                                            log.paint(Tone::Ok, log.glyph_ok()),
                                            advertised.join(", "),
                                            if snat { " (masqueraded)" } else { "" }
                                        )),
                                        // LOUD, not swallowed: a router that cannot
                                        // forward must not look like one that can.
                                        Err(e) => log.say(&log.paint(
                                            Tone::Err,
                                            &format!(
                                                "  cannot carry {}: {e}",
                                                advertised.join(", ")
                                            ),
                                        )),
                                    }
                                }
                            }
                            if m.is_userspace() {
                                log.say(&format!(
                                    "  {} L3 overlay {} (userspace, zero privilege)",
                                    log.paint(Tone::Brand, "●"),
                                    addr
                                ));
                                log.say(&log.paint(
                                    Tone::Warn,
                                    "    host firewall/nftables are NOT enforced here; only mesh membership + the expose allowlist gate access",
                                ));
                                log.say(
                                    "    native tools reach <peer>.mesh via `tunlion forward <peer>:<port> --socks` (no kernel route in userspace)",
                                );
                                // Auto-start SOCKS5 proxy when kernel TUN is unavailable.
                                // Opt-out via --no-proxy-fallback or `tunlion set auto-proxy off`.
                                let auto_proxy =
                                    host.settings_get_bool("auto-proxy") && !no_proxy_fallback;
                                if auto_proxy {
                                    // Bind FIRST, then say what is true. Another daemon
                                    // (another HOME on this machine) or a hand-started
                                    // proxy may hold 1080 already.
                                    match ports.daemon.start_proxy(&server, relay).await {
                                        Ok((port, lines)) => {
                                            let note = if port == 1080 {
                                                String::new()
                                            } else {
                                                " (1080 was taken)".to_string()
                                            };
                                            log.say(&format!(
                                                "  {} started SOCKS5 proxy on 127.0.0.1:{port}{note} (set your tools' proxy to this)",
                                                log.paint(Tone::Ok, log.glyph_ok())
                                            ));
                                            for line in lines {
                                                log.say(&format!("  {line}"));
                                            }
                                        }
                                        Err(why) => log.say(&log.paint(
                                            Tone::Warn,
                                            &format!(
                                                "  no SOCKS5 proxy: {why}. To run one on a free port: `tunlion forward <device>:<port> --socks --port <free port>`"
                                            ),
                                        )),
                                    }
                                }
                            } else {
                                // Kernel mode is dual-stack: show the v4 address too
                                // (userspace has no v4 endpoint yet, so it is omitted
                                // above to avoid implying a route that does not exist).
                                let v4 = m
                                    .my_addr_v4()
                                    .map(|a| format!(" / {a}"))
                                    .unwrap_or_default();
                                log.say(&format!(
                                    "  {} L3 overlay {}{} on tunlion0",
                                    log.paint(Tone::Brand, "●"),
                                    addr,
                                    v4
                                ));
                                // Show the .mesh name that resolves to this machine.
                                let my_name = host.hostname();
                                log.say(&format!(
                                    "    this machine resolves as {}{}",
                                    sanitize_host(&my_name),
                                    ".mesh"
                                ));
                            }
                            // Add this machine's own address to MagicDNS so
                            // `<name>.mesh` resolves locally (not just peers).
                            // Uses the tunlion device name (from `tunlion set name`
                            // or hostname if unset), sanitized for DNS.
                            if let Some((v6, v4_addr)) = m.identity_addrs() {
                                let my_name = ports
                                    .env
                                    .config_name
                                    .clone()
                                    .unwrap_or_else(|| host.hostname());
                                let v4 = Some(v4_addr);
                                m.names_insert("__self__", &sanitize_host(&my_name), v6, v4)
                                    .await;
                                if !m.is_userspace() {
                                    m.refresh_hosts().await;
                                }
                                // Configure sshd to listen on overlay addresses if enabled.
                                if host.settings_get_bool("sshd-overlay") {
                                    let v6_str = v6.to_string();
                                    let v4_str = v4_addr.to_string();
                                    if let Err(e) =
                                        ports.daemon.configure_sshd_overlay(&v6_str, &v4_str)
                                    {
                                        log.say(
                                            &log.paint(Tone::Warn, &format!("  sshd-overlay: {e}")),
                                        );
                                    }
                                }
                            }
                            Some(m)
                        }
                        Err(e) => {
                            log.say(&log.paint(Tone::Warn, &format!("  L3 disabled: {e}")));
                            l3_status = L3Status::down("none", e.to_string());
                            if let Ok(text) = serde_json::to_string(&l3_status) {
                                host.l3_state_report(&text);
                            }
                            None
                        }
                    }
                }
            }
            None => {
                l3_status = L3Status::down(
                    "none",
                    "tun-addr is not set (run: tunlion set tun-addr auto, then tunlion up)",
                );
                None
            }
        }
    } else {
        l3_status = L3Status::down("none", "the daemon is not running");
        None
    };
    #[cfg(feature = "mesh")]
    let mut l3_status_json = serde_json::to_value(&l3_status)
        .unwrap_or_else(|_| json!({"state": "down", "mode": "none", "reason": "L3 state unavailable"}));
    #[cfg(feature = "mesh")]
    if let Ok(text) = serde_json::to_string(&l3_status) {
        host.l3_state_report(&text);
    }
    #[cfg(not(feature = "mesh"))]
    let l3_status_json = json!({"state": "down", "mode": "none", "reason": "this build has no mesh feature"});
    // `tunlion expose`: once the overlay is up, bind the persisted ports on the
    // overlay address. The optional exposer lives in the host server; the loop
    // only asks it to reconcile.
    if let Some(m) = l3.as_ref() {
        let n = ports.servers.start_expose(m.clone()).await;
        if n > 0 {
            log.say(&format!(
                "  {} exposing {} port{} on the overlay",
                log.paint(Tone::Brand, "●"),
                n,
                if n == 1 { "" } else { "s" }
            ));
            if m.is_userspace() {
                log.say(&log.paint(
                    Tone::Dim,
                    "    (userspace overlay: paired peers reach these directly; the host firewall does not filter them)",
                ));
            }
        }
    }
    // overlay address and forward each to its local target. Reconciled live on a
    // ReloadExpose control request (expose/unexpose without a restart).
    // G-k: peer-left delivery is best-effort, a browser can close having
    // delivered every byte yet never emit its leave (observed under load,
    // gate 6). Tick the loop on a 2s timeout so a fallback quiet-check can
    // exit cleanly instead of idling to the connect-timeout.
    let mut last_quiet: Option<Instant> = None;
    let quiet_window = ports.env.quiet_window;
    // C30 phase 2: roster reconciliation from sync digests, a missed
    // peer-joined/left self-corrects. Absence must hold for TWO consecutive
    // digests before a drop (one digest can race a join in flight). The
    // per-surface counters and the liveness deferral live on `Conn` because
    // each link must be judged by exactly one surface (see `digest_note`).
    // A fresh signaling sid is not evidence of absence. The server applies our
    // re-subscribe as part of that same `sync`, while the PEER is still
    // re-subscribing on its own new sid, so the first digest on the new socket
    // can legitimately omit it. Skip the first digest after a Welcome or a
    // successful reconnect and start both windows over; otherwise a miss from
    // before the flap plus this one retires a live link.
    let mut digest_epoch_fresh = false;
    let mut digest_alone = false;
    // C30 phase 3: link mini-sync, state pings every ~10s per link.
    let mut last_state_ping = Instant::now();
    // The state ping in flight per link (`spawn_state_ping`).
    let mut state_pings: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
    // Cross-platform `expose` apply: the control socket is unix-only, so on
    // Windows an `expose` in a sibling process could only write expose.json and
    // believe it. Reconcile on a short tick wherever an L3 endpoint exists, and
    // let expose-bound.json be the truth the CLI waits for.
    let mut last_expose_tick = Instant::now();
    // Refresh the published L3 state every second: a stalled/removed endpoint
    // must downgrade `ready`, and a live one must keep the file fresh enough
    // for `expose --list`/`status` to trust it.
    #[cfg(feature = "mesh")]
    let mut last_l3_tick = Instant::now();
    // The per-second L3 state refresh is a file write with fsyncs: it runs on
    // a blocking thread, one at a time (see the tick below).
    #[cfg(feature = "mesh")]
    let mut l3_state_job: Option<tokio::task::JoinHandle<()>> = None;
    // L2 (ssh/TCP tunnel) acceptor: one mux per link, created on the first
    // l2-open seen on that link. `l2_enabled` is computed once above (it also
    // gates the direct-QUIC path); reused here for the mux/cap machinery.
    let mut l2_muxes: HashMap<String, Arc<l2::Mux>> = HashMap::new();
    // Shell-class opens parked while their link's possession proof is in
    // flight (settle-then-evaluate): re-driven on proof, denied at the
    // settle bound. Bounded (2 per link, 32 per daemon) at park time.
    let mut parked_opens: Vec<ParkedOpen> = Vec::new();
    // Sweep counter for the settle retry cadence: while an open is parked,
    // every third sweep (about 300ms at the parked tick) re-issues the
    // possession challenge even when a hold is nominally live.
    let mut settle_ticks: u32 = 0;
    // Warm-pty session -> (pid, sid), so a `pty-resize` op relays to the right stream.
    // Outstanding `reach` liveness probes for THIS loop. A pong is routed back
    // only into the registry owned by the loop that sent the ping, bound to the
    // link it arrived on and the peer that link names, so a pong for another
    // probe cannot complete this loop's waiter. The loop's handle is dropped on
    // exit; a probe still in flight holds its own handle and removes itself
    // when it answers or its bounded window expires.
    // Warm ssh-bootstrap reply sockets awaiting the peer's ack (see PendingBootstraps).
    // Warm-link reuse: ONLY the registered `up` daemon exposes the local control
    // socket (a short-lived `recv`/`send` must never bind it and steal the
    // daemon's path). When a sibling `tunlion shell --ssh`/`netcat`/`forward` asks to
    // reach a peer we already hold a link to, we open a new L2 stream over that
    // warm link instead of making the sibling establish a fresh one. `ctl_tx`
    // was created (and `serve` spawned, when we are the daemon) before the
    // banner, so a mint racing the bind cannot happen; `ctl_rx` is consumed
    // below.

    // Hold `ctl_tx` for the loop's life so `ctl_rx` stays open (recv pends, never
    // spins) even when `serve` was not spawned (non-unix, or not the daemon).
    // web-shell (#4): persistent PTY sessions, keyed by a stable browser-chosen
    // session id, OUTLIVE the link that opened them. A dropped data channel
    // DETACHES (does not kill) the shell; a reconnect with the same session id
    // reattaches and replays buffered output. Process-wide for the whole loop.
    // Per-link map of the PTY sids currently bound to a session on that link, so
    // a link drop can DETACH exactly those sessions (and a clean l2-close ends
    // the right one). pid -> (sid -> session_id).
    let mut pty_bindings: HashMap<String, HashMap<u32, String>> = HashMap::new();
    // web-shell: per-sid resize senders are now owned by each Mux (l2.rs) so they
    // are freed on every teardown path (H-1: closes the prior pty_resizers leak).
    // Bug 5: surface the single-host mDNS wedge hint once after repeated stuck.
    let mut stuck_while_connecting = 0u32;
    let mut wedge_hint_shown = false;
    let _saw_known_peer: HashSet<String> = HashSet::new();
    // C12 live-pairing: the roster (`devices`) is loaded ONCE at startup, and
    // KnownPeer events only fire for channels we've SUBSCRIBED. A device paired
    // into the shared store by a SEPARATE `tunlion pair` process AFTER the
    // daemon is up was therefore invisible until restart, it never got a
    // subscription, so its "appeared, connecting" flow never fired and it
    // could not connect (no transfer, no web-shell). We now re-scan the store
    // on a modest cadence and subscribe to any NEW device's channel live; the
    // session digest (which includes `sess.channels`) repairs a lost subscribe
    // on the next tick. Existing channels and live links are untouched.
    let mut known_channels: std::collections::HashSet<String> =
        devices.iter().map(|(_, s)| host.channel_of(s)).collect();
    if cfg!(feature = "fleet") {
        known_channels.extend(ports.identity.fleet_channel());
    }
    let mut last_devices_scan = Instant::now();
    // Fleet auto-mesh link state, keyed by peer sid.
    //   pending  dialed off the fleet channel, certificate NOT yet proven. Such a
    //            link is reachable but authorizes nothing, and in particular must
    //            not receive an L3 route (see the l3-announce arm below).
    //   verified fleet-hello checked out against our owner key.
    //   greeted  we already sent ours, so a mutual hello does not ping-pong.
    // L3/fleet binding on a transport with NO RFC-5705 exporter (the relay /
    // DataChannel path). `Announce::verify` and `fleet-hello` are bound to the
    // link so a captured message cannot be replayed onto another one, and
    // direct-QUIC supplies that binding for free. A DataChannel does not, and
    // webrtc-rs exposes no DTLS exporter, so the two ends establish one by
    // challenge instead: each side picks a random nonce and sends it, and the
    // PEER signs against it. Freshly generated per link, so a message captured
    // on one link is useless on the next, which is the property the exporter was
    // providing.
    //   ours[pid]   what WE chose: verify messages arriving from that peer.
    //   theirs[pid] what THEY chose: sign messages we send to them.
    let mut bind_ours: HashMap<String, Vec<u8>> = HashMap::new();
    let mut bind_theirs: HashMap<String, Vec<u8>> = HashMap::new();
    // The transport source each pid's nonces were exchanged on. A replacement
    // transport can reuse the same peer id; nonces from the previous transport
    // must not be carried across (see the reset in `ChannelReady`).
    let mut bind_source: HashMap<String, net::SourceId> = HashMap::new();
    // How many times a transport-source change cleared each pid's nonce maps.
    // Diagnostic only: reported with every fleet-hello verdict (`fhello`).
    let mut bind_resets: HashMap<String, u32> = HashMap::new();
    // The challenge epoch (installed link generation + source), our outstanding
    // challenge with its bounded retry, and superseded nonces kept verify-only
    // for a short TTL (recv/fleet_bind.rs). `bind_ours` stays the current nonce.
    let mut bind_epoch: HashMap<String, fleet_bind::Epoch> = HashMap::new();
    let mut bind_challenge: HashMap<String, fleet_bind::Challenge> = HashMap::new();
    let mut bind_retired: HashMap<String, fleet_bind::Retired> = HashMap::new();
    let fleet_trace = ports.env.fleet_hello_trace.clone();
    // Links already reported by the unverified watchdog, by (pid, generation).
    let mut fleet_unverified_said: HashSet<(String, u32)> = HashSet::new();
    let mut fleet_pending: std::collections::HashSet<String> = Default::default();
    // When we last armed a fleet direct for a peer, so the arm sites (the
    // roster push and the sibling's repeated transport-offer) cannot start an
    // unbounded number of direct attempts and fill the retirement drain.
    let mut fleet_arm_at: std::collections::HashMap<String, Instant> = Default::default();
    let mut fleet_verified: std::collections::HashSet<String> = Default::default();
    // Peer-triggered store writes run off the loop, in order (StoreLane).
    let store_lane = StoreLane::start(tx.clone());
    // Receive completions run off the loop too, on their own lane.
    let recv_lane = StoreLane::start(tx.clone());
    // Device keys whose fleet index write is queued or running, so a repeat
    // hello from the same device does not queue a second one.
    #[cfg(feature = "fleet")]
    let mut fleet_indexing: HashSet<[u8; 32]> = HashSet::new();
    // Device keys whose certificate renewal is queued or running (owner side).
    let mut cert_renewing: HashSet<[u8; 32]> = HashSet::new();
    // Links whose verified identity-expose is being recorded (StoreLane).
    let mut exposing: HashSet<String> = HashSet::new();
    // The sender became unreachable (its reconnect ladder ran out) while a
    // completion of its bytes was still running: once the last completion is
    // answered with nothing stored, the receive fails as it would have then.
    let mut sender_exhausted = false;
    // Offers that arrived while this link's `fleet-hello` was still in flight.
    // Verification is MUTUAL and the two directions are not synchronized: the
    // sender proves US, then offers, and its offer can beat our verification of
    // IT. Deciding then reads `binding=None` on a link that is about to be
    // Proven, and the gate declines a transfer it would have allowed a moment
    // later. Measured as a ~1-in-6 spurious decline between two siblings. The
    // answer is to wait for the identity to settle, not to widen the gate:
    // whether the peer is authorized is exactly what is still being computed.
    let mut fleet_deferred_offers: Vec<(String, DeferredControl, Instant)> = Vec::new();
    // Fleet auto-mesh: hellos from siblings whose certificate verified but whom
    // the owner's signed roster we hold does not list (yet). Held, not
    // admitted and not dropped: the roster usually arrives first, but when a
    // sibling's hello wins that race the link must not be lost for good. Each
    // accepted roster replays these through the same verification.
    let mut fleet_unlisted_hellos: std::collections::HashMap<String, DeferredControl> =
        Default::default();
    // Brokered meeting places we have joined: channel -> its one-time secret.
    // Kept so a peer arriving on one is proved by that secret, exactly as a
    // paired peer is proved by a pair secret.
    // The value also carries the device key of the sibling that brokered it,
    // so revoking that key closes the meeting place it opened (revocation_live).
    let mut brokered: HashMap<String, (String, crate::recv::revocation::BrokeredBy)> =
        HashMap::new();
    // Links dialed on a brokered meeting place, by pid -> who brokered it. Each
    // adoption of such a link (first DirectReady and every repair) is re-bound
    // to the broker's proven identity, never to the name the peer announced.
    let mut brokered_pids: HashMap<String, crate::recv::revocation::BrokeredBy> = HashMap::new();
    // Forget / revoke, live (revocation_live.rs). `revocation_snap` is the store
    // the last sweep acted on; a different one, or a `revocation-sync` request
    // (`revocation_sweep_now`), runs the sweep on this iteration's scan.
    // `revoked_secrets` collects held secrets the store dropped, wherever they
    // were noticed, until the sweep closes the links that used them.
    let mut revocation_snap = ports.daemon.revocation_snapshot();
    let mut revocation_sweep_now = false;
    // Links whose device's invitation ended, already withdrawn (said once).
    let mut expired_unrouted: std::collections::HashSet<String> = Default::default();
    let mut revoked_secrets: std::collections::HashSet<String> = Default::default();
    // Meeting places of devices forgotten while this daemon ran. The server keeps
    // us listed on them, so the forgotten device still finds us there; a dial on
    // one is answered `not-recognized` (a refusal it reports at once, exit 4)
    // instead of being buffered until its sender times out.
    let mut forgotten_channels: std::collections::HashSet<String> = Default::default();
    // Links whose peer claimed a pairing this store does not hold (its
    // pair-proof failed: forgotten here, or never paired). Every shell-class
    // open on such a link is refused as unrecognized before any handler runs,
    // so a forgotten device hears who refused it and why, not "serving is off"
    // or "no grant", which named fixes that cannot apply.
    let mut unrecognized_pids: std::collections::HashSet<String> = Default::default();
    let mut revocation_waiters: Vec<Req> = Vec::new();
    // How long an offer may wait for its sender to prove itself before we decide
    // anyway. Bounded on purpose: waiting forever for a hello that never comes
    // would turn a clean decline into the 45s timeout it replaced.
    let fleet_offer_grace = ports.env.fleet_offer_grace;
    // Which binding epoch each verdict and each hello we sent belongs to
    // (`fleet_bind::Standing`), so a rotation drops only what an older
    // binding earned and a hello sent on an older binding is sent again.
    let mut fleet_standing = fleet_bind::Standing::default();

    // Daemon-managed mount state: the daemon holds the sshfs child processes and
    // monitors their health centrally instead of spawning per-mount threads.
    let mut last_mount_check = Instant::now();

    // WARM-HOLD: periodic check for warm peers that need connections
    let mut last_warm_hold_tick = Instant::now();

    // P2 (GAP-2): outer reconnect / re-announce loop state for the long-lived
    // acceptor. `reconnect(false)` means a severed signaling TCP leaves the
    // socket dead with NO further events, the acceptor zombies and the sender
    // can't rediscover it (the documented `no peer connected` failure that
    // up_supervisor.sh patched from outside the binary). We close it IN-CORE:
    //  - `last_signaling`  : monotonic time of the last inbound signaling event;
    //                        any inbound Ev that originates from the socket bumps
    //                        it (welcome/synced/peer-*/signal/known-peer/...).
    //  - silence watchdog  : if it goes silent past `signaling_silence_ms` (and
    //                        a forced `sync` emit doesn't restore it), the link
    //                        is dead, re-dial. This is the AUTHORITATIVE trigger
    //                        because a hard TCP sever fires no close callback.
    //  - Ev::SignalingDown : the socket.io close/error fast-path accelerant.
    // Only the daemon acceptor self-heals (`signaling_self_heal`); the one-shot
    // recv/send paths re-invoke fresh, so they keep failing fast (unchanged).
    // TUNLION_TEST_NO_SIGNALING_RECONNECT reverts to the OLD no-outer-loop path
    // so the signaling-drop gate's A/B baseline can prove the acceptor ZOMBIES
    // without the fix (the detector/loop is load-bearing, not incidental).
    let signaling_self_heal = daemon && !test_hooks::no_signaling_reconnect();
    let mut last_signaling = Instant::now();
    let mut signaling_down_since: Option<Instant> = None;
    let mut reconnect_attempt: u32 = 0;
    let mut last_reconnect_try = Instant::now();
    let mut reconnect_wait = Duration::ZERO;
    // When the current connection came up (None while down). The ladder only
    // restarts after a connection that stayed up signaling_health::STABLE_AFTER.
    let mut signaling_up_since: Option<Instant> = Some(Instant::now());
    let mut down_reason = String::new();
    // When the forced `sync` probe went out (None: no probe outstanding).
    let mut probed_silence: Option<Instant> = None;
    // Repeated reconnect lines are collapsed, not written once per cycle.
    let mut signaling_log = signaling_health::LogCollapse::default();
    let mut health = signaling_health::Health::default();
    if signaling_self_heal {
        health.note_serving();
        host.report_signaling(health.snapshot_json());
    }
    // A daemon that started without the server is down from the first tick:
    // the ladder re-dials it in the background.
    if start_offline && signaling_self_heal {
        let now = Instant::now();
        signaling_down_since = Some(now);
        signaling_up_since = None;
        last_reconnect_try = now;
        reconnect_wait = Duration::from_secs(1);
        health.note_down("unreachable at start");
        host.report_signaling(health.snapshot_json());
    }
    // The re-dial runs in its own task so a server that drops packets (a
    // connect that takes its whole timeout) never stalls this loop: links,
    // the control socket and local discovery keep being served meanwhile.
    let mut reconnect_task: Option<tokio::task::JoinHandle<anyhow::Result<filament_signal::Client>>> = None;
    let mut last_watchdog = Instant::now();
    // Link self-heal cadence (the multi-minute-outage fix, #3). A transport that
    // died past the QUIC idle timeout lingers in `links` as a zombie and SUPPRESSES
    // the KnownPeer re-dial (start_direct early-returns when a link exists), so the
    // overlay never recovers. We DROP dead links here (so the next KnownPeer
    // re-push re-establishes, single-driver + glare-safe = the model's proven
    // disconnect->recover) but do NOT re-dial ourselves - a timer-based re-dial on
    // BOTH ends caused a supersede storm. The L3 route is intentionally KEPT
    // (continuity), so the re-establish's add_peer swaps the transport under the
    // same overlay IP and the session resumes.
    let mut last_link_health = Instant::now();
    // Periodic liveness observation: refreshes lastSeen for devices with a
    // live link, independent of traffic. Without this an idle-but-connected
    // device would decay against its offline budget and be reaped while alive.
    let mut last_liveness_observe = Instant::now();
    // Periodic sweep: marks lapsed delegated records (deadline passed, no
    // observation revived them). State-only; the gate already denies past the
    // deadline, the sweep is what makes LAPSED visible in `devices`.
    let mut last_sweep = Instant::now();
    // The lapsed sweep and the LAN state file run OFF the loop (see their
    // sites below); each keeps at most one job in flight.
    let mut sweep_job: Option<tokio::task::JoinHandle<(usize, Option<String>)>> = None;
    let mut lan_state_job: Option<tokio::task::JoinHandle<()>> = None;
    // Whether the delisted-sibling store problem was already said (once per
    // episode, not every sweep).
    let mut delisted_problem_said = false;
    let mut last_renewal_check = Instant::now();
    let mut last_route_reconcile = Instant::now();
    let mut last_wg_check = Instant::now();
    // Owner-only roster push: mint + push the mesh roster on membership change,
    // validity refresh, or a newly-established link.
    let mut last_roster_push = Instant::now();

    // The single linearized readiness edge: published exactly once, immediately
    // before dispatch, after every required initialization. It is deliberately
    // distinct from the console banner (printed before Conn/sector setup) and
    // from optional post-dispatch work. Nothing awaited and optional may sit
    // between this edge and entering the loop. The systemd notifier and the
    // `up --detach` ready marker consume this one edge, so they cannot disagree
    // about when the daemon was ready. No-op for a one-shot receive, which has
    // transfer-completion semantics instead of an "engine is serving" edge.
    if daemon {
        readiness.publish(|| {
            // systemd Type=notify: announce readiness once the serving loop is
            // about to run. No-op when not run under systemd.
            ports.daemon.sdnotify_ready();
            ports.daemon.sdnotify_status("up - serving");
            // The same edge for `up --detach`, which has no systemd to tell it.
            ports.daemon.mark_daemon_ready();
        });
    }

    // Optional mount restoration is NOT a readiness gate. It starts after the
    // ready edge and after dispatch, reports degraded status on failure, and is
    // owned by this invocation so `RecvCleanup::finish` cancels and joins it on
    // normal return. A slow or hung restore can no longer delay serving after
    // readiness was announced.
    {
        let host = host.clone();
        let log = log.clone();
        let server = server.to_string();
        cleanup.tasks.push(tokio::spawn(async move {
            if let Err(e) = host.restore_mounts(&server, relay).await {
                log.say(&format!("warning: failed to restore mounts: {e}"));
            }
        }));
    }

    // The deadline starts when the loop starts, not when the process did: the
    // caller asked "wait N seconds for a sender", not "be ready in N seconds".
    let receive_started = Instant::now();
    // Test-hooks builds: judge every daemon iteration's busy time (idle wait
    // in the select excluded) against a one-second budget, so ANY test that
    // happens to park an await in this loop reports it with the handler's
    // name (recv::loop_budget). Empty and free in a production build.
    let mut loop_budget = test_hooks::LoopBudget::new(daemon);

    loop {
        // Real-loop latency gate: a test-only line per iteration, so the worker
        // gate can measure the maximum gap between iterations. No call in a
        // production build (test_hooks::loop_beat is empty there).
        test_hooks::loop_beat();
        loop_budget.finish(log.as_ref());
        loop_budget.enter("prelude");
        conn.pump_builds();
        sync_tasks.reap_sync_tasks(log.as_ref()).await;
        // Reap completed blocking writers every iteration: the handles are
        // owned until their write lands, but a long-lived daemon must not keep
        // one per chunk for its whole life.
        writer_tasks.reap(log.as_ref()).await;
        // Live posture: a `tunlion grant <dev> shell` (or the revoke of the last
        // shell grant) applies to the RUNNING daemon on the next open. Computed once at startup, it silently required a
        // restart and refused every granted device with "shell serving is off".
        let was_l2 = l2_enabled;
        l2_enabled = l2_launch || ports.store.any_shell_grant();
        // A grant (or the revoke of the last one) changed what this machine
        // serves: say so on the links that are already up. The `caps` message
        // went out only at ChannelReady, so a browser that was connected when
        // the owner ran `grant` showed no Shell button until it reconnected.
        // Spawned: a send must never block this loop on a dead peer.
        if let Some(caps) = caps_reannounce(was_l2, l2_enabled) {
            for l in conn.links.values() {
                if let Some(t) = l.transport.clone() {
                    let caps = caps.clone();
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(5), t.send_control(&caps))
                            .await;
                    });
                }
            }
        }
        // systemd liveness watchdog: ping on a throttle (well under WatchdogSec).
        // If this loop WEDGES on an await, the pings stop and systemd restarts us
        // - the backstop for the stall that also freezes the reconnect code.
        if daemon && last_watchdog.elapsed() >= Duration::from_secs(5) {
            ports.daemon.sdnotify_watchdog();
            last_watchdog = Instant::now();
        }
        // Shutdown-hang repro hook: once links are live, freeze the event loop
        // forever, faithfully simulating a peer transport whose inline write
        // never returns. The graceful Ev::Interrupted can no longer be processed;
        // only the signal-owned force-exit watchdog can still terminate us. No-op
        // unless TUNLION_TEST_WEDGE_LOOP is set (test-hooks builds only).
        if test_hooks::wedge_loop_on_shutdown() && !conn.links.is_empty() {
            std::future::pending::<()>().await;
        }
        if !daemon && !keep_open && st.streams_idle() {
            if let Some(what) = sender_cancelled.take() {
                conn.present.clear_sticky();
                let _ = tokio::time::timeout(Duration::from_secs(1), sio.disconnect()).await;
                bail!(
                    "the sender cancelled the transfer because it could not read its file ({what}); \
                     nothing of it was kept here{}",
                    if st.completed > 0 {
                        format!(" ({} other file(s) were received)", st.completed)
                    } else {
                        String::new()
                    }
                );
            }
        }
        // A one-shot receive that refused or declined everything it was offered
        // ends here, at once, with its own reason and code (recv_report). It
        // used to hold the line for the sender, which had already been told
        // no, and then blame it: "the sender is unreachable ... Nothing was
        // received", exit 6, for a receiver whose own disk was full. It waits
        // only for the sender to leave, or a few seconds for another offer.
        if !daemon
            && !keep_open
            && st.completed == 0
            && st.streams_idle()
            && st.pending.is_empty()
            && st.recv_pending_offers.is_empty()
        {
            if let Some(since) = report.since_last_refusal() {
                let sender_gone = conn.rejoin.waiting_rejoin.is_some() || conn.links.is_empty();
                if sender_gone || since >= Duration::from_secs(3) {
                    if let Some(e) = report.refused_outcome() {
                        conn.present.clear_sticky();
                        let _ =
                            tokio::time::timeout(Duration::from_secs(1), sio.disconnect()).await;
                        return Err(anyhow::Error::new(crate::recv::report::RefusedFailure {
                            kind: e.kind,
                            message: e.message,
                        }));
                    }
                }
            }
        }
        // A one-shot receive whose sender left and did not come back ends here,
        // saying what is actually on disk and how it can actually continue.
        // The shared rejoin expiry in `next_ev` said "partial state kept for
        // resume" whether or not anything was kept, and "re-run `receive
        // <code>`" for a code that already burned.
        if !daemon {
            if let Some(since) = conn.rejoin.waiting_rejoin {
                if since.elapsed() > conn.rejoin.rejoin_window {
                    conn.present.clear_sticky();
                    let why = format!(
                        "the sender is unreachable: it disconnected and did not come back within {}s",
                        conn.rejoin.rejoin_window.as_secs()
                    );
                    bail!(crate::recv::transfer_truth::sender_gone_message(
                        &why,
                        &crate::recv::transfer_truth::kept_partials(&session_parts),
                        &dir,
                        code_claimed,
                    ));
                }
            }
        }
        // A one-shot receive with a deadline ends here, before selecting again:
        // nothing has arrived, so there is nothing left to wait for. Exit 6 is
        // "nobody answered", which a script can tell apart from a failed
        // transfer (1) or a refused one (4).
        if receive_timed_out(
            receive_started.elapsed(),
            timeout.map(Duration::from_secs),
            st.completed,
        ) {
            conn.present.clear_sticky();
            let secs = timeout.unwrap_or(0);
            let _ = tokio::time::timeout(Duration::from_secs(1), sio.disconnect()).await;
            return Err(anyhow::Error::new(receive_timeout_failure(secs)));
        }
        if daemon {
            cleanup.watchdog.tick(log.clone());
            #[cfg(feature = "sim")]
            {
                let sim_hold = crate::sim_rt::take_sim_inline_stall_ms();
                if sim_hold > 0 {
                    loop_budget.enter("sim-stall-hold");
                    tokio::time::sleep(Duration::from_millis(sim_hold)).await;
                }
            }
            // Loop-stall exit gate: hold this loop once, as a wedged await
            // would, so the gate can prove a short stall recovers and a long
            // one exits. Zero (and every production build) is a no-op.
            let hold = test_hooks::stall_loop_once_ms();
            if hold > 0 {
                log.critical(&format!("LOOP-STALL-HOLD ms={hold}"));
                loop_budget.enter("test-stall-hold");
                tokio::time::sleep(Duration::from_millis(hold)).await;
                loop_budget.enter("prelude");
            }
        }
        cleanup.tasks.reap(log.as_ref()).await;
        // Read before the select: a code ceremony is in flight (see the
        // event wait below for why that shortens the wait).
        let ceremony_live = recv_code_path && !recv_pake_done && !st.recv_cers.is_empty();
        loop_budget.idle();
        let ev = tokio::select! {
            biased;
            // Warm-link reuse request from a sibling process. Handle it inline
            // (we own `conn`/`l2_muxes` here), then fall through like a tick. For
            // a non-daemon this branch pends forever (ctl_tx held, serve unspawned).
            req = ctl_rx.recv() => {
                if let Some(req) = req {
                    loop_budget.enter("ctl");
                    #[cfg(unix)]
                    loop_budget.event(req.kind.kind());
                    // Bootstrap defers its reply (awaits the peer's ack via this
                    // loop), so it can't go through the inline handle_warm_req; it
                    // stashes the socket in pending_bootstrap instead.
                    #[cfg(unix)]
                    {
                        // `tunlion set` live-reconfigure: re-read the changed key
                        // into this loop's live state, then report whether it took
                        // without a restart. Handled here (we own dir/policy/sess).
                        if let ReqKind::Reconfigure { key } = &req.kind {
                            let key = key.clone();
                            let live = ports.servers.apply_reconfigure(
                                &key, &mut dir, &mut shell_policy, &mut shell_user,
                                l2_enabled, &mut sess, &sio, &my_uid,
                            ).await;
                            req.reply(&json!({ "ok": true, "live": live })).await;
                        } else if matches!(&req.kind, ReqKind::RevocationSync) {
                            // `devices forget` / `revoke`: apply the store NOW.
                            // Parked, and answered by the sweep below on this
                            // same iteration, so the reply means it is done.
                            revocation_sweep_now = true;
                            revocation_waiters.push(req);
                        } else if matches!(&req.kind, ReqKind::Depart) {
                            // `down` on an ephemeral device: tell the owner it
                            // is leaving over the links held here, so the owner
                            // removes it now instead of at the end of its
                            // offline budget. Bounded per link.
                            let mut told = 0usize;
                            if let Some(frame) = ports.identity.ephemeral_depart_frame() {
                                for l in conn.links.values() {
                                    let Some(t) = l.transport.as_ref().filter(|t| t.is_alive()) else {
                                        continue;
                                    };
                                    let sent = tokio::time::timeout(Duration::from_secs(2), async {
                                        let ok = t.send_control(&frame).await.is_ok();
                                        let _ = t.flush().await;
                                        ok
                                    })
                                    .await
                                    .unwrap_or(false);
                                    told += usize::from(sent);
                                }
                            }
                            req.reply(&json!({ "ok": true, "told": told })).await;
                        } else if matches!(&req.kind, ReqKind::Wake) {
                            // Nothing to do here: receiving this event IS the point.
                            // The loop now runs its top-level arm gate this same
                            // iteration, so a just-minted invitation's enrollment
                            // channel is subscribed before the joiner can arrive.
                            req.reply(&json!({ "ok": true })).await;
                        } else if matches!(&req.kind, ReqKind::L3State) {
                            // `addr`/`devices --json`/`expose`: report the LIVE
                            // endpoint, never a derived address that cannot bind.
                            req.reply(&json!({ "ok": true, "l3": l3_status_json.clone() })).await;
                        } else if matches!(&req.kind, ReqKind::ReloadExpose) {
                            // `tunlion expose`/`unexpose`: reconcile overlay
                            // listeners from expose.json. live:true only if L3 is up.
                            let (live, count): (bool, usize) = if l3.is_some() {
                                (true, ports.servers.reload_expose().await)
                            } else {
                                (false, 0)
                            };
                            req.reply(&json!({ "ok": true, "live": live, "count": count })).await;
                        } else if matches!(&req.kind, ReqKind::Reload) {
                            // `tunlion update` reload: only safe when a supervisor
                            // will bring us back (systemd sets INVOCATION_ID). Reply
                            // FIRST (the shutdown closes the ctl socket), then take the
                            // SAME graceful path SIGTERM does - which cleanly closes the
                            // QUIC links so peers re-establish and L3 recovers - by
                            // raising SIGTERM on ourselves. systemd's Restart=always
                            // then starts the new binary with fresh ambient caps: no
                            // manual restart, no sudo. Unsupervised, we decline (exiting
                            // would just leave the node down).
                            let supervised = ports.env.supervised;
                            req.reply(&json!({ "ok": true, "reloading": supervised })).await;
                            if supervised {
                                log.say("tunlion: reloading onto the updated binary (graceful restart)");
                                ports.daemon.request_reload();
                            }
                        } else if matches!(&req.kind, ReqKind::Dial { .. }) {
                            // Overlay dial (proxy `.mesh` fallback): resolve the peer
                            // to its VERIFIED overlay address ourselves, dial it over
                            // L3, and bridge the ctl socket to it. Spawned so the
                            // long-lived splice never blocks the event loop.
                            #[cfg(feature = "mesh")]
                            if let ReqKind::Dial { peer, port } = &req.kind {
                                let (peer, port) = (peer.clone(), *port);
                                match l3.as_ref() {
                                    Some(m) => {
                                        let m = m.clone();
                                        tokio::spawn(async move {
                                            let Some(addr) = m.addr_of(&peer).await else {
                                                req.reject("unknown overlay peer").await;
                                                return;
                                            };
                                            // BOUNDED. A port the peer did not expose can
                                            // black-hole the SYN, and an unbounded dial held
                                            // the proxy's client with no reply at all.
                                            let t0 = filament_transport::clock::Instant::now();
                                            match tokio::time::timeout(OVERLAY_DIAL_BOUND, m.dial(addr, port)).await {
                                                Ok(Ok(mut stream)) => {
                                                    // An exposed port's overlay listener completes
                                                    // the handshake before `expose` dials what is
                                                    // behind it, so a connect is not an answer.
                                                    // Settle first: the peer closing at once means
                                                    // nothing listens there (SOCKS 0x05), and the
                                                    // proxy must not say "granted" and then hold.
                                                    let window = overlay_settle_window(t0.elapsed());
                                                    let mut first = vec![0u8; 16 * 1024];
                                                    let got = match tokio::time::timeout(window, tokio::io::AsyncReadExt::read(&mut stream, &mut first)).await {
                                                        Ok(Ok(0)) | Ok(Err(_)) => {
                                                            req.reject(OVERLAY_TARGET_CLOSED).await;
                                                            return;
                                                        }
                                                        Ok(Ok(n)) => n,
                                                        Err(_) => 0,
                                                    };
                                                    let mut sock = req.accept().await;
                                                    if got > 0 && tokio::io::AsyncWriteExt::write_all(&mut sock, &first[..got]).await.is_err() {
                                                        return;
                                                    }
                                                    let _ = tokio::io::copy_bidirectional(&mut sock, &mut stream).await;
                                                }
                                                Ok(Err(e)) => req.reject(&format!("overlay dial failed: {e}")).await,
                                                Err(_) => req.reject(OVERLAY_DIAL_TIMED_OUT).await,
                                            }
                                        });
                                    }
                                    None => req.reject("L3 overlay is not up").await,
                                }
                            }
                            #[cfg(not(feature = "mesh"))]
                            req.reject("L3 overlay not supported on this build").await;
                        } else if matches!(&req.kind, ReqKind::Bootstrap { .. }) {
                            ports.daemon.warm_bootstrap(&conn, &tx, req).await;
                        } else if matches!(&req.kind, ReqKind::Mount { .. }) {
                            ports.daemon.mount(req, &server, relay).await;
                        } else if matches!(&req.kind, ReqKind::Unmount { .. }) {
                            ports.daemon.unmount(req).await;
                        } else if matches!(&req.kind, ReqKind::ListMounts) {
                            ports.daemon.list_mounts(req).await;
                        } else if matches!(&req.kind, ReqKind::MountHealth { .. }) {
                            ports.daemon.mount_health(req).await;
                        } else if matches!(&req.kind, ReqKind::CapStatus) {
                            let counts = host.cap_shadow_counts();
                            let action_counts = host.cap_action_counts();
                            req.reply(&json!({
                                "ok": true,
                                "counts": {
                                    "la_authorized": counts.la_authorized,
                                    "la_denied": counts.la_denied,
                                    "la_narrowed": counts.la_narrowed,
                                    "la_no_header": counts.la_no_header,
                                    "ld_authorized": counts.ld_authorized,
                                    "ld_denied": counts.ld_denied,
                                    "ld_no_header": counts.ld_no_header,
                                    "ceiling_denied": counts.ceiling_denied,
                                    "ceiling_admitted": counts.ceiling_admitted,
                                },
                                "by_action": action_counts,
                                "flip_ready": counts.flip_ready(),
                                // The signaling link as the serving loop sees it, so
                                // `status` and `doctor` can tell a daemon that answers
                                // here but is off the server (or keeps dropping) from a
                                // healthy one. The host reports it; null means it has
                                // no signaling link to describe.
                                "signaling": host.signaling_snapshot(),
                                "summary": counts.summary(),
                                // #244: the LIVE shell posture. `revoke <dev> shell`
                                // reads this so it can say when the shell it just
                                // revoked is still being handed out by the policy.
                                "shell_policy": shell_policy.label(),
                                "shell_auto": shell_policy.auto_names(),
                                // Every other daemon flag, so `up` over this
                                // daemon can tell whether the flags it was
                                // given are already in effect.
                                "launch": host.launch_report(
                                    server,
                                    &dir,
                                    relay,
                                    shell_user.as_deref(),
                                    no_proxy_fallback,
                                ),
                            })).await;
                        } else if matches!(&req.kind, ReqKind::ListWarm) {
                            ports.daemon.list_warm(req, &conn).await;
                        } else if let ReqKind::FleetRendezvous { name } =
                            req.kind.clone()
                        {
                            // Broker a PRIVATE meeting place for a one-shot.
                            //
                            // The reliability problem this solves: a one-shot
                            // `send` joins the fleet channel, where every sibling
                            // is, and has to work out which of them is the target
                            // while they all answer. The daemon does not have that
                            // problem, because it already holds a
                            // certificate-verified link to the peer. So it mints a
                            // single-use secret, hands it over THAT link, and both
                            // ends meet on channel_of(secret) where exactly two
                            // parties exist.
                            //
                            // The secret doubles as the proof, which is why this
                            // reuses the most-tested path in the product rather
                            // than adding one: `send --to` already knows how to
                            // meet a known device on a shared secret. Its
                            // authenticity is inherited from the link it travelled
                            // over, which was verified by certificate.
                            //
                            // It must be the sibling's DAEMON link: only a link
                            // that completed fleet-hello here accepts a
                            // `fleet-rendezvous` at the far end. A one-shot of
                            // that sibling, still lingering on a meeting place it
                            // was brokered earlier, carries the same proven name,
                            // and picking it handed the secret to a process that
                            // never joins, so the send timed out as unreachable.
                            let broker_link = crate::conn::warm_link_for(&conn, &name)
                                .filter(|(pid, _)| fleet_verified.contains(pid))
                                .or_else(|| {
                                    conn.links.iter().find_map(|(pid, l)| {
                                        (fleet_verified.contains(pid)
                                            && l.verified_name.as_deref() == Some(name.as_str()))
                                        .then(|| l.transport.clone().map(|t| (pid.clone(), t)))
                                        .flatten()
                                        .filter(|(_, t)| t.is_alive())
                                    })
                                });
                            match broker_link {
                                Some((pid, t)) => {
                                    let secret = fresh_secret();
                                    let sent = t
                                        .send_control(&json!({
                                            "type": "fleet-rendezvous",
                                            "secret": secret,
                                        }))
                                        .await
                                        .is_ok();
                                    if sent {
                                        log.debug(&format!(
                                            "fleet-rendezvous: brokered for '{name}' over pid={pid}"
                                        ));
                                        req.reply(&json!({ "ok": true, "secret": secret })).await;
                                    } else {
                                        req.reject("could not reach that peer over the warm link").await;
                                    }
                                }
                                None => {
                                    req.reject(&format!("no verified link to '{name}'")).await;
                                }
                            }
                        } else if matches!(&req.kind, ReqKind::ListPending) {
                            let mut requests = host.requests_load();
                            host.requests_expire(&mut requests);
                            req.reply(&json!({
                                "ok": true,
                                "requests": requests,
                            })).await;
                        } else if let ReqKind::ApproveRequest { id, allow, expires } = &req.kind {
                            let id = *id;
                            let allow = allow.clone();
                            let expires = *expires;
                            let mut requests = host.requests_load();
                            host.requests_expire(&mut requests);
                            if let Some(r) = requests.iter_mut().find(|r| r.id == id && r.status == "pending") {
                                let peer = r.peer.clone();
                                let cap = r.capability.clone();
                                if let Some(bar) = host.request_bar(&peer) {
                                    // The gate refuses this device whatever is
                                    // granted; never record an approval for it.
                                    r.status = REQUEST_WITHDRAWN.to_string();
                                    host.requests_save(&requests);
                                    req.reject(&crate::consent::request_bar_refusal(id, &peer, bar)).await;
                                } else if cap != allow {
                                    req.reject(&format!("request {id} is for '{cap}', not '{allow}'")).await;
                                } else if !cap::grant_active(expires, cap::now_secs()) {
                                    req.reject("grant expiry must be in the future").await;
                                } else if let Err(e) = host.device_set_cap(&peer, &cap, true, Some(expires)) {
                                    req.reject(&format!("grant failed: {e}")).await;
                                } else if let Err(e) = host.issue_signed_bounded_grant(&peer, &cap, expires).and_then(|signed| {
                                    if signed { ports.store.mark_bounded_cap_source(&peer, &cap, "signed").map_err(|e| e.to_string()) } else { Ok(()) }
                                }) {
                                    req.reject(&format!("signed grant failed: {e}")).await;
                                } else {
                                    r.status = "approved".to_string();
                                    r.granted_at = Some(cap::now_secs());
                                    host.requests_save(&requests);
                                    req.reply(&json!({ "ok": true, "id": id, "peer": peer, "capability": cap, "expires": expires })).await;
                                }
                            } else {
                                req.reject(&format!("request {id} not found or not pending")).await;
                            }
                        } else if let ReqKind::DenyRequest { id } = &req.kind {
                            let id = *id;
                            let mut requests = host.requests_load();
                            host.requests_expire(&mut requests);
                            if let Some(r) = requests.iter_mut().find(|r| r.id == id && r.status == "pending") {
                                r.status = "denied".to_string();
                                host.requests_save(&requests);
                                req.reply(&json!({ "ok": true, "id": id })).await;
                            } else {
                                req.reject(&format!("request {id} not found or not pending")).await;
                            }
                        } else {
                            // Auto-warm: feed LRU for pty and exec sessions
                            // (bounded, no leak). An exec is exactly the kind of
                            // short, repeated use that should keep one link warm
                            // for the next one; the warm-hold machine owns the
                            // per-peer cap and the dial policy, not each CLI.
                            if let ReqKind::Pty { peer, .. } | ReqKind::Exec { peer, .. } | ReqKind::SendLink { peer, .. } = &req.kind {
                                conn.note_warm_use(peer);
                            }
                            ports.daemon.warm_req(&conn, &mut l2_muxes, &tx, req).await;
                        }
                    }
                    #[cfg(not(unix))]
                    ports.daemon.warm_req(&conn, &mut l2_muxes, &tx, req).await;
                }
                None
            }
            res = tokio::time::timeout(
                // While opens are parked the loop ticks fast, so a proof
                // dispatched this iteration is acted on promptly instead of
                // up to a full 2s later (a settled release must not miss its
                // own bound). Idle cost is unchanged when nothing is parked.
                //
                // Same for a code ceremony in flight: the progression block
                // that sends our SPAKE2 element and our confirmation runs at
                // the top of an iteration, but the events that make them
                // sendable (a candidate's channel opening, its element
                // arriving) are handled at the bottom. Waiting the full 2s
                // in between cost a cross-network `receive <code>` about 4s
                // between "authenticating..." and "authenticated" (two such
                // waits, measured 4.0 to 4.1s in 4 of 5 runs). The ceremony
                // is budgeted, so the fast tick is too.
                // And while a warm exec runs as initiator: a refusal for it
                // rides a link stream that is drained once per loop turn, and
                // the cutting side holds that link open only for a short
                // budget waiting for the acknowledgement.
                if parked_opens.is_empty() && !ceremony_live && !l2::mux::warm_exec_live() {
                    Duration::from_secs(2)
                } else {
                    Duration::from_millis(100)
                },
                crate::recv::events::next_ev(&mut rx, &conn, !st.pending.is_empty()),
            ) => match res {
                Ok(Ok(ev)) => ev,
                // A daemon is not one sender's receiver: a peer that left
                // mid-transfer and outlived its rejoin window closes that
                // window, and the daemon keeps serving everyone else (its
                // .part stays for a later resume). A one-shot ends here.
                Ok(Err(e)) if daemon && conn.rejoin.waiting_rejoin.is_some() => {
                    log.debug(&format!(
                        "tunlion: rejoin window closed ({e:#}); the daemon keeps serving"
                    ));
                    conn.rejoin.waiting_rejoin = None;
                    None
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => None, // tick: run the settle sweep + quiet-check below
            },
        };

        loop_budget.enter("periodic");
        let ev = match ev {
            Some(ev) => conn.stage_event(ev),
            None => None,
        };
        if let Some((e, _)) = &ev {
            loop_budget.event(e.kind());
            loop_budget.detail(|| control_type(e));
        }

        // Store writes a peer asked for, finished off the loop (StoreLane):
        // apply what they mean for the loop's state.
        loop_budget.enter("store-lane");
        for done in store_lane.take_done().into_iter().chain(recv_lane.take_done()) {
            match done {
                #[cfg(feature = "fleet")]
                StoreDone::FleetIndexed { pid, generation, device_pub, shown, result } => {
                    fleet_indexing.remove(&device_pub);
                    let line = match result {
                        Ok(stored) => {
                            // Bind the link to the record just created, as the
                            // hello's handler did when the write ran inline:
                            // without it the FIRST contact leaves verified_name
                            // unset until a later reconnect re-runs the lookup.
                            // Only the same link (generation), still proven by
                            // the same device key, and not bound meanwhile: a
                            // link that changed since is not the one the
                            // certificate named.
                            if let Some(l) = conn.link_mut(&pid).filter(|l| {
                                l.generation == generation
                                    && l.identity_device_pub == Some(device_pub)
                                    && l.verified_name.is_none()
                            }) {
                                l.verified_name = Some(stored.clone());
                            }
                            log.debug(&format!("fleet peer indexed as '{stored}'"));
                            format!("outcome=indexed why=indexed-new-record name={stored:?}")
                        }
                        Err(e) => {
                            log.debug(&format!("fleet peer not indexed: {e}"));
                            format!("outcome=not-indexed why=index-write-failed name={shown:?} err={e:?}")
                        }
                    };
                    fleet_hello_note(
                        log.as_ref(),
                        fleet_trace.as_deref(),
                        &format!("fhello-index pid={pid} {line} dev={}", hex::encode(device_pub)),
                    );
                }
                StoreDone::PolicyMerged { pid, new_ops } => {
                    if new_ops > 0 {
                        log.debug(&format!("fleet policy from {pid}: {new_ops} new op(s)"));
                    }
                }
                StoreDone::LanLearned { pid, name, paired, learned } => {
                    if !paired {
                        log.debug(&format!("lan: hello from {pid} ignored (identity not proven)"));
                    } else if learned {
                        log.debug(&format!("lan: learned {name}'s addresses"));
                    }
                }
                StoreDone::CertRenewed { pid, device_pub, outcome } => {
                    cert_renewing.remove(&device_pub);
                    // Answer the device that asked, and only while the link
                    // still carries the key the certificate was signed for.
                    let asked = conn
                        .link(&pid)
                        .is_some_and(|l| l.identity_device_pub == Some(device_pub));
                    match (outcome, asked) {
                        (_, false) => log.debug(
                            "  cert renewal not answered: the requester's link is gone or changed",
                        ),
                        (CertRenewal::Unsigned, true) => {}
                        (CertRenewal::Refused, true) => {
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&json!({"type": "identity-cert-renew-error"}))
                                    .await;
                            }
                        }
                        (CertRenewal::Renewed { cert, deadline }, true) => {
                            if let Some(l) = conn.link_mut(&pid) {
                                l.identity_cert_expires = Some(deadline);
                            }
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&json!({
                                        "type": "identity-cert-renew-ack",
                                        "cert": cert.to_json(),
                                    }))
                                    .await;
                            }
                        }
                    }
                }
                StoreDone::CertAdopted => {}
                StoreDone::IdentityExposed { pid, nonce, cert, petname, record } => {
                    exposing.remove(&pid);
                    // The proof answered the challenge held for this link
                    // when it was checked. A challenge re-issued since (a
                    // replaced transport, an expired hold) gets its own
                    // answer; a link that went has nothing to prove.
                    let held = nonce.is_some()
                        && identity_nonces.get(&pid).map(|(n, _, _)| *n) == nonce;
                    if !held || conn.link(&pid).is_none() {
                        log.debug(&format!(
                            "  identity proof for {pid} not applied: the link or the challenge it answered changed while it was recorded"
                        ));
                        crate::recv::identity::say_pin_outcome(&record, &petname, log.as_ref());
                    } else if crate::recv::identity::admitted_as_another_device(&conn, &pid, &cert) {
                        log.say(&format!(
                            "l2: identity-expose dropped for {pid}: the certificate names a different device than the sibling admitted on this link"
                        ));
                        crate::recv::identity::say_pin_outcome(&record, &petname, log.as_ref());
                    } else {
                        crate::recv::identity::apply_identity_proof(
                            &mut conn,
                            &pid,
                            &cert,
                            &record,
                            &petname,
                            log.as_ref(),
                        );
                        identity_nonces.remove(&pid);
                        // Release held ChannelReady: Proven settled before timeout.
                        if let Some((held_t, _deadline)) =
                            st.pending_proven.lock().unwrap().remove(&pid)
                        {
                            let _ = tx.send(Ev::sourced_channel_ready(pid, held_t));
                        }
                    }
                }
                StoreDone::Swept { pid, sid, sender, placed } => {
                    let reoffers = st
                        .completing
                        .remove(&(pid.clone(), sid))
                        .map(|c| c.reoffers)
                        .unwrap_or_default();
                    if placed? {
                        st.completed += 1;
                        if let Some(name) = sender {
                            conn.note_warm_use(&name);
                        }
                    }
                    for (p, ov) in reoffers {
                        let _ = tx.send(ov.into_event(&p));
                    }
                }
                StoreDone::RosterStored { epoch, result } => match result {
                    Ok(true) => {
                        log.debug(&format!("roster: accepted epoch {epoch} from owner"));
                        // The roster is the owner's revocation channel for
                        // siblings: sweep NOW, so a sibling the owner removed
                        // loses its link at once rather than on the next store
                        // change.
                        revocation_sweep_now = true;
                        for (hp, hv) in std::mem::take(&mut fleet_unlisted_hellos) {
                            if conn.links.contains_key(&hp) {
                                let _ = tx.send(hv.into_event(&hp));
                            }
                        }
                    }
                    Ok(false) => {}
                    Err(e) => log.debug(&format!("roster: rejected: {e}")),
                },
                StoreDone::RecvCompleted { pid, sid, ack_sid, id, sender, outcome } => {
                    let reoffers = st
                        .completing
                        .remove(&(pid.clone(), sid))
                        .map(|c| c.reoffers)
                        .unwrap_or_default();
                    match outcome {
                        Completion::Failed(e) => return Err(e),
                        Completion::Refused { fid, token, msg } => {
                            st.verify_fails.remove(&id);
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&protocol::refuse_msg(&fid, token, &msg))
                                    .await;
                            }
                        }
                        Completion::GaveUp { name } => {
                            log.critical(&log.paint(
                                Tone::Err,
                                &format!(
                                    "  {name}: whole-file checksum still wrong after {MAX_VERIFY_FAILS} re-fetches, refusing to accept a corrupt file (partial kept)"
                                ),
                            ));
                            st.verify_fails.remove(&id);
                        }
                        Completion::Refetch { inc, req_offset, restart_from_zero } => {
                            let mut inc = *inc;
                            let fails = st.verify_fails.entry(id.clone()).or_insert(0);
                            *fails += 1;
                            if restart_from_zero {
                                log.debug(&log.paint(
                                    Tone::Warn,
                                    &format!(
                                        "  {}: received all bytes but whole-file checksum FAILED (corrupt), re-fetching from 0 (attempt {})",
                                        inc.name, *fails
                                    ),
                                ));
                            } else {
                                log.debug(&log.paint(
                                    Tone::Warn,
                                    &format!(
                                        "  {}: TRUNCATED ({}/{}), checksum can't match yet; re-requesting the rest (attempt {})",
                                        inc.name,
                                        crate::present::human(req_offset),
                                        crate::present::human(inc.size),
                                        *fails
                                    ),
                                ));
                            }
                            writer_tasks.join_sid(&pid, sid, log.as_ref()).await;
                            inc.completion.reset(&inc.end_seen);
                            st.by_sid.insert((pid.clone(), sid), inc);
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&protocol::accept_msg(&id, req_offset))
                                    .await;
                            }
                        }
                        Completion::Unverified => {
                            st.completed += 1;
                            conn.note_completed_transfer(&pid, sender.as_deref());
                        }
                        Completion::NotPlaced => {
                            st.verify_fails.remove(&id);
                        }
                        Completion::Verified { name: nm } => {
                            st.verify_fails.remove(&id);
                            st.completed += 1;
                            conn.note_completed_transfer(&pid, sender.as_deref());
                            // BUG-ACKLOSS reproducer: tear the link DOWN at the
                            // instant the ack is due, so the sender never sees it and
                            // its transport observes ApplicationClosed(0,""). In
                            // `=once` mode this fires only the FIRST time, so a daemon
                            // receiver recovers (delivers) on the re-dial.
                            //
                            // RESTORED 2026-08-30. This arm was wired in 12a8db82 and
                            // was gone by the next commit, with no commit deleting it;
                            // the else-if chain survived MINUS its first arm, which is
                            // what a botched conflict resolution looks like. For ~620
                            // commits `cli/tests/ack-loss-repro.sh` set
                            // TUNLION_TEST_PREMATURE_CLOSE=1 and NOTHING READ IT, so
                            // its "premature" round ran an ordinary transfer and the
                            // promptness verdict measured the happy path.
                            // `hooks_that_nothing_calls` now fails if any hook loses
                            // its last call site again.
                            if test_hooks::premature_close_after_ack()
                                && !(test_hooks::premature_close_once()
                                    && test_hooks::premature_already_fired())
                            {
                                if test_hooks::premature_close_once() {
                                    test_hooks::premature_mark_fired();
                                }
                                log.say(&log.paint(
                                    Tone::Warn,
                                    &format!(
                                        "    [test] {nm} PREMATURE-CLOSE at ack (reproducing ack-loss / corpse)"
                                    ),
                                ));
                                // Drop first: its close releases a sync task parked in a write.
                                conn.drop_link(&pid);
                                sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                            } else if test_hooks::suppress_delivery_ack() {
                                log.say(&log.paint(
                                    Tone::Warn,
                                    &format!("    [test] {nm} verified but SUPPRESSING delivery-ack"),
                                ));
                            } else if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&crate::recv::files::delivery_ack(
                                        &id,
                                        ack_sid,
                                        &ports.env.delivery,
                                    ))
                                    .await;
                                // OFF THE LOOP. The ack is already queued and
                                // goes out on its own; the flush only waits
                                // for the peer to acknowledge it, and a
                                // sender that reads the ack and exits never
                                // does. Unbounded inline, that parked the
                                // whole loop (gate 11c, G-k); bounded inline
                                // it still held the loop for up to
                                // ACK_FLUSH_BUDGET on every file whose sender
                                // left, which the loop budget (#731) reported
                                // as `handler/Control:file-end` 2007 ms. Nothing
                                // after this point depends on the flush, so it
                                // runs on its own task with the same bound.
                                let flush_t = t.clone();
                                tokio::spawn(async move {
                                    let _ = tokio::time::timeout(ACK_FLUSH_BUDGET, flush_t.flush()).await;
                                });
                                log.say(&log.paint(
                                    Tone::Dim,
                                    &format!("    {nm} verified (whole-file sha256 matched), acked"),
                                ));
                            }
                        }
                    }
                    // Re-offers of this transfer that waited for it: decide them
                    // now (a stored file is re-acked, anything else resumes).
                    for (p, ov) in reoffers {
                        let _ = tx.send(ov.into_event(&p));
                    }
                }
                StoreDone::Departed { pid, name } => {
                    if let Some(name) = name {
                        log.say(&format!(
                            "{} {name} departed; slot freed immediately",
                            log.paint(Tone::Dim, "·")
                        ));
                        if let Some(t) = conn.transport_of(&pid) {
                            let _ = t
                                .send_control(&json!({"type": "depart-ack", "name": name}))
                                .await;
                        }
                    }
                }
            }
        }

        // The sender's reconnect ladder ran out while a completion of its
        // bytes was running. Now that none is, fail as the exhaustion would
        // have if nothing was stored.
        if sender_exhausted && st.completing.is_empty() {
            sender_exhausted = false;
            if st.completed == 0 {
                bail!(crate::recv::transfer_truth::sender_gone_message(
                    &format!(
                        "the sender is unreachable: the connection to it failed {MAX_ATTEMPTS} times"
                    ),
                    &crate::recv::transfer_truth::kept_partials(&session_parts),
                    &dir,
                    code_claimed,
                ));
            }
        }

        // Settle sweep: re-drive parked shell-class opens whose link proved
        // since parking (same link AND same device key, else the proof is
        // for someone else), deny those past their settle bound. Zero cost
        // when nothing is parked. Re-drive calls the same handler the live
        // path uses, which re-gathers everything fresh -- a revoke during
        // the hold therefore denies. Never blocks: releases and denies are
        // ordinary handler calls in this loop's turn, not spawned tasks
        // awaiting anything (the loop must stay live; see serve_exec).
        loop_budget.enter("parked-opens");
        if !parked_opens.is_empty() {
            let now = Instant::now();
            let mut fire = Vec::new();
            let mut expire = Vec::new();
            let mut stale = Vec::new();
            parked_opens.retain(|p| {
                let live = conn
                    .link(&p.pid)
                    .map(|l| (l.identity_binding, l.identity_device_pub, l.generation));
                match sweep_arm(p.device_pub, p.generation, live, now, p.deadline) {
                    // The re-driven handler re-gathers everything fresh, so
                    // a revoke during the hold denies there.
                    SweepArm::Fire => {
                        fire.push(p.clone());
                        false
                    }
                    SweepArm::IdentityChanged => {
                        stale.push((p.clone(), "peer identity changed during hold"));
                        false
                    }
                    // The parked open belongs to the dead transport; deny
                    // rather than serving it there or lingering to expiry.
                    SweepArm::Replaced => {
                        stale.push((p.clone(), "link replaced during hold"));
                        false
                    }
                    SweepArm::Dropped => {
                        stale.push((p.clone(), "link dropped during hold"));
                        false
                    }
                    SweepArm::Expired => {
                        expire.push(p.clone());
                        false
                    }
                    SweepArm::Keep => true,
                }
            });
            // A close may only ride the SAME link generation the open was
            // parked on. sids are per-Mux and start at 0, so after a
            // reconnect the parked sid can name an unrelated live stream on
            // the new link -- sending there would kill someone else's
            // stream. When the generation moved, the denial is local-only
            // (the peer's own stream died with its old link anyway).

            for p in expire {
                // Name the link AND the fact that no proof arrived. A bare
                // "timed out settling" hid the single most important fact about
                // this failure for hours: the peer answered no challenge at all
                // (it is usually still re-establishing), as opposed to answering
                // with something we rejected.
                log.say(&format!(
                    "l2: {:?} open timed out settling ({}ms); denying -- {} answered no possession challenge",
                    p.kind, p.settle_ms, p.pid,
                ));
                if conn.link(&p.pid).map(|l| l.generation) == Some(p.generation) {
                    if let Some(t) = conn.transport_of(&p.pid) {
                        let _ = t
                            .send_control(&serde_json::json!({
                                "type": "l2-close",
                                "sid": p.sid,
                                "err": settle_timeout_reason(p.settle_ms),
                            }))
                            .await;
                    }
                } else {
                    log.say(&format!(
                        "l2: {:?} open expired on a replaced link; not answering",
                        p.kind
                    ));
                }
                // The link just failed its own identity probe for the whole
                // window, which is the strongest evidence we get that it is
                // stale (a live peer answers in milliseconds; observed live:
                // the peer answers, the frame never arrives, because the
                // connection it answers on is not the one we hold). Dropping
                // it stops `warm_link_for` from selecting it again, so the
                // caller's retry -- we send a RETRYABLE reason -- establishes
                // a fresh link instead of parking on the same corpse.
                // Drop first: its close releases a sync task parked in a write.
                conn.drop_link(&p.pid);
                sync_tasks.cancel_sync_for_pid(&p.pid, log.as_ref()).await;
            }
            for (p, reason) in stale {
                log.say(&format!("l2: {:?} open dropped: {reason}", p.kind));
                if conn.link(&p.pid).map(|l| l.generation) == Some(p.generation) {
                    if let Some(t) = conn.transport_of(&p.pid) {
                        let _ = t
                            .send_control(&serde_json::json!({
                                "type": "l2-close",
                                "sid": p.sid,
                                "err": reason,
                            }))
                            .await;
                    }
                }
            }
            // An open can outlive the challenge issued for it: the link may
            // have churned (re-adopted pid, replaced transport) between the
            // challenge and the park, and a proof nobody solicited never
            // arrives. Re-issue while it waits; the issuer dedupes on a LIVE
            // hold, so this cannot clobber an in-flight nonce.
            settle_ticks = settle_ticks.wrapping_add(1);
            let retry_due = settle_ticks % 3 == 0;
            for p in &parked_opens {
                let Some(t) = conn.transport_of(&p.pid) else {
                    continue;
                };
                // A live hold for THIS transport normally means "already
                // challenged, do not clobber the nonce". Two exceptions,
                // both needed for a park to terminate in a proof:
                //   - the hold belongs to a REPLACED transport (the peer's
                //     answer can never arrive on the link we have now), and
                //   - the retry cadence fires: a challenge whose answer was
                //     lost in flight -- observed live, the peer logs
                //     "identity challenge answered" while the owner's frame
                //     dispatch never sees it -- must be retried on the SAME
                //     link, or the open waits out its whole window on a
                //     proof that no longer exists anywhere. Each retry puts
                //     a fresh nonce in the map and the peer answers the
                //     latest one, so a match is guaranteed once a frame
                //     survives.
                let held_same_link = st
                    .pending_proven
                    .lock()
                    .unwrap()
                    .get(&p.pid)
                    .map(|(held_t, deadline)| {
                        !ports.identity.hold_expired(*deadline) && Arc::ptr_eq(held_t, &t)
                    })
                    .unwrap_or(false);
                // A held nonce is still usable: RE-SEND the same challenge
                // (idempotent for the peer, and it cannot race the reply the
                // way a fresh nonce would). A fresh nonce is minted only when
                // the hold is absent, expired, or belonged to another
                // transport, which is exactly when the old nonce is dead.
                let nonce_alive = identity_nonces
                    .get(&p.pid)
                    .map(|(_, issued, _)| now.duration_since(*issued) < PROVEN_CHALLENGE_DEADLINE)
                    .unwrap_or(false);
                if held_same_link && nonce_alive {
                    if retry_due {
                        if ports
                            .identity
                            .resend_identity_challenge(&t, &p.pid, &mut identity_nonces)
                            .await
                        {
                            log.debug(&format!(
                                "settle: re-sent the held identity challenge to {}",
                                p.pid
                            ));
                        }
                    }
                    continue;
                }
                ports
                    .identity
                    .issue_proven_challenge_and_hold(
                        &conn,
                        &p.pid,
                        &t,
                        &st.pending_proven,
                        &mut identity_nonces,
                    )
                    .await;
                // The hold must not outlive its own deadline: the readiness
                // sites spawn this timer, and the settle re-drive has to as
                // well, or an expired hold lingers and suppresses later
                // challenges for the same link. Remove only if the deadline
                // we just installed is the one still there (a newer hold for
                // the same link must survive our timer).
                let pending = st.pending_proven.clone();
                let hold_pid = p.pid.clone();
                let installed = st
                    .pending_proven
                    .lock()
                    .unwrap()
                    .get(&hold_pid)
                    .map(|(_, d)| *d)
                    .unwrap_or_else(Instant::now);
                tokio::spawn(async move {
                    tokio::time::sleep(PROVEN_CHALLENGE_DEADLINE).await;
                    let mut m = pending.lock().unwrap();
                    if m.get(&hold_pid).map(|(_, d)| *d) == Some(installed) {
                        m.remove(&hold_pid);
                    }
                });
            }
            for p in fire {
                log.say(&format!("l2: {:?} open proven; re-driving", p.kind));
                let Some(t) = conn.transport_of(&p.pid) else {
                    crate::conn::dropped_no_transport(
                        log.as_ref(),
                        &p.pid,
                        &format!("parked {:?} open", p.kind),
                    );
                    continue;
                };
                match p.kind {
                    ParkKind::Exec => {
                        ports
                            .servers
                            .open_exec(
                                &mut conn,
                                p.pid.clone(),
                                &p.v,
                                &shell_policy,
                                &shell_user,
                                &mut l2_muxes,
                                l2_enabled,
                                &mut parked_opens,
                            )
                            .await;
                    }
                    ParkKind::Pty => {
                        crate::recv::servers::shell::open_pty(
                            &ports,
                            &mut conn,
                            p.pid.clone(),
                            &p.v,
                            &shell_policy,
                            &shell_user,
                            &mut l2_muxes,
                            &mut pty_bindings,
                            l2_enabled,
                            &mut parked_opens,
                        )
                        .await;
                    }
                    ParkKind::SshSign => {
                        ports
                            .servers
                            .ssh_sign(
                                &mut conn,
                                &p.pid,
                                t.clone(),
                                &p.v,
                                &shell_policy,
                                &mut parked_opens,
                            )
                            .await;
                    }
                    ParkKind::Sync => {
                        // The re-drive re-checks transport under its own label;
                        // admission then resolves it again from the same link.
                        if stop.is_cancelled() {
                            continue;
                        }
                        if conn.transport_of(&p.pid).is_none() {
                            crate::conn::dropped_no_transport(
                                log.as_ref(),
                                &p.pid,
                                &format!("parked {:?} open", p.kind),
                            );
                            continue;
                        }
                        if let Some((sid, task)) = crate::recv::servers::dispatch_open_sync(
                            &ports,
                            host.as_ref(),
                            &mut conn,
                            &p.pid,
                            &p.v,
                            &mut l2_muxes,
                            &dir,
                            &mut parked_opens,
                        )
                        .await
                        {
                            sync_tasks
                                .track_sync_task(p.pid.clone(), sid, task, log.as_ref())
                                .await;
                        }
                    }
                    ParkKind::Forward => {
                        if let Some(task) = crate::recv::servers::open_forward(
                            &ports,
                            host.as_ref(),
                            &mut conn,
                            p.pid.clone(),
                            &p.v,
                            &shell_policy,
                            &mut l2_muxes,
                            l2_enabled,
                            &mut parked_opens,
                        )
                        .await
                        {
                            cleanup.tasks.push(task);
                        }
                    }
                }
            }
        }

        // C30: converge session state (no-op unless diverged/stale/unconfirmed).
        loop_budget.enter("session-tick");
        sess.tick(&sio).await;

        // L1-a ephemeral PAKE progression (recv code path), PER CANDIDATE PEER.
        // For each candidate's ceremony whose link is up: send our SPAKE2 element,
        // then (once K + both DTLS fingerprints exist) the key-confirmation MAC.
        // Each ceremony is independent, so a decoy peer that never replies just
        // sits until ITS budget expires (dropped below), never blocking the real
        // sender's ceremony. The agreed secret is DISCARDED after auth, never
        // stored. Once one peer authenticates (`recv_pake_done`) we stop driving
        // candidates: the sender is settled.
        if recv_code_path && !recv_pake_done {
            let pids: Vec<String> = st.recv_cers.keys().cloned().collect();
            for pid in pids {
                let send_msg = st
                    .recv_cers
                    .get_mut(&pid)
                    .and_then(|c| c.take_msg_payload());
                if let Some(data) = send_msg {
                    sio.emit("signal", json!({ "to": pid, "data": data }))
                        .await
                        .ok();
                }
                let has_k = st.recv_cers.get(&pid).map(|c| c.has_k()).unwrap_or(false);
                if has_k {
                    let fps = match conn.link(&pid) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    if let Some((my_fp, their_fp)) = fps {
                        let conf = st
                            .recv_cers
                            .get_mut(&pid)
                            .and_then(|c| c.take_confirm_payload(&my_fp, &their_fp));
                        if let Some(data) = conf {
                            sio.emit("signal", json!({ "to": pid, "data": data }))
                                .await
                                .ok();
                        }
                    }
                }
            }
        }
        // Per-peer budgets: a candidate whose ceremony never completes within its
        // own budget is dropped INDIVIDUALLY (an unrelated decoy, or an old peer
        // that won't run v2). Dropping it never bails the receive; the real sender
        // keeps its own live budget. Only relevant before someone authenticates.
        if recv_code_path && !recv_pake_done {
            let now = Instant::now();
            let expired: Vec<String> = st
                .recv_deadlines
                .iter()
                .filter(|(_, dl)| now > **dl)
                .map(|(pid, _)| pid.clone())
                .collect();
            for pid in expired {
                st.recv_deadlines.remove(&pid);
                st.recv_cers.remove(&pid);
                st.recv_pending_offers.remove(&pid);
                log.debug(&format!(
                    "recv: candidate {pid} did not authenticate in budget, dropped"
                ));
            }
        }
        // Overall deadline: the backstop. Once we are matched into the sender's
        // room a candidate channel arms this; if NO peer authenticates within it,
        // fail the whole `recv` loudly (a genuinely absent / old sender, mirroring
        // the previous single-budget intent and TUNLION_PAIR_GRACE_SECS) rather
        // than hanging forever.
        if recv_code_path && !recv_pake_done {
            if let Some(dl) = recv_pake_overall_deadline {
                if Instant::now() > dl {
                    bail!(recv_pake_expired_message(
                        recv_pake_heard,
                        recv_pake_budget.as_secs()
                    ));
                }
            }
        }

        // P2 (GAP-2): the OUTER RECONNECT / RE-ANNOUNCE loop for the long-lived
        // acceptor. Runs only in the daemon path; the one-shot recv/send paths
        // re-invoke fresh on failure and so never need it.
        loop_budget.enter("signaling-heal");
        if signaling_self_heal {
            // (1) Liveness accounting. Any inbound signaling event proves the
            // socket is alive; a successful `sync` ack (Ev::Synced) is the
            // strongest signal (the server answered). The fast-path close/error
            // callback marks the link down immediately, but ONLY for the
            // current connection: a close of one this loop already replaced is
            // history (see signaling_health, defect 1). Acting on it is what
            // turned one late close into an endless reconnect storm.
            //
            // An inbound event no longer resets the backoff ladder: the new
            // connection's own `welcome` did, so the ladder could never climb
            // (defect 2). Only a connection that stays up STABLE_AFTER does.
            let mut saw_down = false;
            match ev.as_ref().map(|(event, _)| event) {
                Some(Ev::SignalingDown(reason, closed)) => {
                    if signaling_health::close_is_current(*closed, sio.id()) {
                        saw_down = true;
                        down_reason = reason.clone();
                    } else {
                        log.debug(&format!(
                            "  signaling: ignoring the close of replaced connection {closed} ({reason}); current is {}",
                            sio.id()
                        ));
                    }
                }
                Some(
                    Ev::Welcome(_)
                    | Ev::Synced(_)
                    | Ev::SignalingAlive
                    | Ev::PeerJoined(_)
                    | Ev::PeerLeft(_)
                    | Ev::Signal(_)
                    | Ev::KnownPeer(_)
                    | Ev::KnownPeerLeft(_)
                    | Ev::PairMatched(_)
                    | Ev::PairOk(_)
                    | Ev::PairCode(_)
                    | Ev::PairUsed(_)
                    | Ev::PairError(_),
                ) => {
                    last_signaling = Instant::now();
                    probed_silence = None;
                }
                _ => {}
            }

            // (2) Silence watchdog, the AUTHORITATIVE trigger. A hard TCP sever
            // fires no close callback, so we watch the inbound gap. Once it
            // exceeds the threshold, fire ONE forced `sync` (the heartbeat); if
            // the socket is alive the server's `synced` ack lands within a tick
            // and resets the gap. If the probe then goes unanswered for its own
            // window, the socket is dead, declare it down.
            //
            // The probe's window is measured from when it was SENT. It used to
            // be judged on the inbound gap alone, so after a freeze longer than
            // twice the threshold the very next loop iteration declared the link
            // dead before the probe could be answered, and re-dialed while the
            // old socket's close was still in flight (the storm's seed).
            let silence = net::signaling_silence_ms();
            let silent_ms = last_signaling.elapsed().as_millis() as u64;
            if signaling_down_since.is_none() {
                let mut declare: Option<String> = None;
                if saw_down {
                    declare = Some(format!("closed ({down_reason})"));
                } else if silent_ms >= silence {
                    match probed_silence {
                        None => {
                            // Heartbeat probe: an ACK'd `sync` round-trip, the only
                            // liveness signal that works for a room-less idle
                            // acceptor. `sess.tick()` can't serve here: it returns
                            // early when there is no room (the `up` case) AND when
                            // the session is already confirmed-fresh, so on a quiet
                            // link it emitted nothing and the watchdog falsely
                            // reconnected every ~30 s, churning presence. The server
                            // acks `sync` unconditionally; the ack wakes the loop as
                            // Ev::SignalingAlive, which resets the gap below.
                            //
                            // Spawned, not awaited: the ack wait is up to 5 s
                            // and the ack already arrives as an event. Awaited
                            // here, a server that stopped answering (a
                            // blackholed route) parked this loop for 5 s per
                            // probe, so the daemon stopped answering its own
                            // control socket while signaling was down.
                            probed_silence = Some(Instant::now());
                            {
                                let (sio, payload, tx) =
                                    (sio.clone(), sess.heartbeat_payload(), tx.clone());
                                tokio::spawn(async move { net::heartbeat(&sio, payload, tx).await });
                            }
                        }
                        Some(sent)
                            if silent_ms >= silence.saturating_mul(2)
                                && sent.elapsed() >= signaling_health::PROBE_WINDOW =>
                        {
                            declare = Some(format!("silent for {}s", silent_ms / 1000));
                        }
                        Some(_) => {}
                    }
                }
                if let Some(why) = declare {
                    let now = Instant::now();
                    signaling_down_since = Some(now);
                    // The ladder restarts only if the link that just went down
                    // had been up long enough to count as stable.
                    reconnect_attempt = signaling_health::attempt_after_close(
                        reconnect_attempt,
                        signaling_up_since.map(|t| now.saturating_duration_since(t)),
                    );
                    signaling_up_since = None;
                    reconnect_wait = signaling_health::reconnect_delay(
                        reconnect_attempt,
                        signaling_health::jitter_unit(),
                    );
                    last_reconnect_try = now;
                    health.note_down(&why);
                    host.report_signaling(health.snapshot_json());
                    // Visible (not just debug): a node dropping off signaling was
                    // previously silent until it bit someone. Collapsed, so a
                    // link that keeps dropping cannot fill the disk with it.
                    if let Some(line) = signaling_log.admit(
                        "down",
                        &format!("signaling link {why}, reconnecting..."),
                        now,
                    ) {
                        log.say(&log.paint(Tone::Warn, &line));
                    }
                    ports
                        .daemon
                        .sdnotify_status("signaling down - reconnecting");
                }
            }

            // (3) Re-dial with bounded, jittered backoff. Idempotent: a fresh
            // `welcome` re-asserts room + channel subscriptions through the C30
            // session (sess.invalidate forces it next tick). Live DATA links are
            // NOT torn down, they ride independent WebRTC/QUIC transports and
            // keep flowing across the cosmetic signaling reconnect (the #28
            // contract).
            if signaling_down_since.is_some()
                && reconnect_task.is_none()
                && last_reconnect_try.elapsed() >= reconnect_wait
            {
                last_reconnect_try = Instant::now();
                reconnect_attempt = reconnect_attempt.saturating_add(1);
                reconnect_wait = signaling_health::reconnect_delay(
                    reconnect_attempt,
                    signaling_health::jitter_unit(),
                );
                // Drop the old client (no-op if already gone). Its close, when
                // it lands, carries the old id and is ignored above.
                let _ = sio.disconnect().await;
                let (ctx, srv, tx2) = (transport_context.clone(), server.to_string(), tx.clone());
                reconnect_task = Some(tokio::spawn(async move { net::reconnect_signaling(&ctx, &srv, tx2).await }));
            }
            if reconnect_task.as_ref().is_some_and(|t| t.is_finished()) {
                let joined = match reconnect_task.take() {
                    Some(t) => t.await.unwrap_or_else(|e| Err(anyhow::anyhow!("reconnect task: {e}"))),
                    None => Err(anyhow::anyhow!("no reconnect task")),
                };
                match joined {
                    Ok(new_sio) => {
                        sio = new_sio;
                        cleanup.signaling = Some(sio.clone());
                        conn.sio = sio.clone();
                        // C30: a fresh sid voids everything the server held,
                        // re-assert room + channels on the next tick. Re-fire
                        // the fast-path join/subscribe immediately too.
                        // A claim sent on the old socket died with it: its
                        // reply goes to a sid that no longer exists. Take the
                        // listening room back so this session stays visible,
                        // and say the code has to be typed again.
                        if claim_in_flight {
                            if let Some(held) = claim_held_room.take() {
                                sess.resume_room(Some(held));
                                claim_in_flight = false;
                                paired = false;
                                log.say(&log.paint(
                                    Tone::Dim,
                                    "  the connection to the server dropped while claiming that code; type it again",
                                ));
                            }
                        }
                        sess.invalidate();
                        // The re-subscribe below (and the `sync` emitted by
                        // `sess.tick`) puts every known-device channel back on
                        // the new socket BEFORE any digest is acted on. The
                        // first digest is still skipped as an absence signal:
                        // the peer's own new sid may not have resubscribed yet.
                        digest_epoch_fresh = true;
                        conn.reset_digest_reconcile();
                        if let Some(room) = sess.room.clone() {
                            sess.emit(
                                &sio,
                                "join",
                                json!({ "room": room, "name": ports.env.display_name, "uid": my_uid }),
                            )
                            .await;
                        }
                        if !sess.channels.is_empty() {
                            let chans = sess.channels.clone();
                            sess.emit(&sio, "subscribe", json!({ "channels": chans }))
                                .await;
                        }
                        sess.tick(&sio).await;
                        // optimistic: a clean connect proves reachability.
                        last_signaling = Instant::now();
                        signaling_down_since = None;
                        signaling_up_since = Some(Instant::now());
                        probed_silence = None;
                        health.note_redialed();
                        host.report_signaling(health.snapshot_json());
                        // Visible: pairs with the "reconnecting..." line so the
                        // recovery is observable end to end. Collapsed with it.
                        if let Some(line) = signaling_log.admit(
                            "up",
                            "signaling reconnected, re-announcing presence",
                            Instant::now(),
                        ) {
                            log.say(&log.paint(Tone::Ok, &line));
                        }
                        ports.daemon.sdnotify_status("up - serving");
                    }
                    Err(e) => {
                        // DEBUG, resilience internal (signaling reconnect retry).
                        log.debug(&log.paint(
                            Tone::Dim,
                            &format!(
                                "  signaling reconnect failed ({e}), retrying in {}ms",
                                reconnect_wait.as_millis()
                            ),
                        ));
                    }
                }
            }
        }

        // Arm-gate: toggle enrollment-channel subscription EVERY loop iteration
        // based on the armed set. Channel-based (not room) because the server
        // supports 1 room/socket. This MUST run at loop top-level, not nested in
        // the signaling-reconnect Ok arm: a stable daemon (signaling never down)
        // would otherwise never subscribe and no ephemeral device could enroll.
        if let Some(uk) = host.user_key() {
            let ek = ports.identity.enroll_channel(&uk.public_key_bytes());
            let armed = ports.identity.is_armed();
            let subscribed = sess.channels.contains(&ek);
            if armed && !subscribed {
                // At the FRONT: appended after 64+ device channels it would be
                // cut by the server's channel cap on every re-sync.
                sess.prioritize_channel(ek.clone());
                let _ = sio.emit("subscribe", json!({ "channels": [ek] })).await;
            } else if !armed && subscribed {
                sess.channels.retain(|c| c != &ek);
                let _ = sio
                    .emit("channel-goodbye", json!({ "channels": [ek] }))
                    .await;
            }
        }

        // Link self-heal (#3): drop links whose transport has DIED so the KnownPeer
        // re-dial (re-pushed on signaling reconnect + periodic sync) can rebuild
        // them. Same action as the on-demand DropLink handler, just proactive; the
        // L3 route is intentionally NOT retracted (continuity), so the re-establish's
        // add_peer swaps the fresh transport under the same overlay IP. We do NOT
        // re-dial here on purpose (single-driver = the model's proven, churn-free
        // recovery; a both-ends timer re-dial storms).
        loop_budget.enter("link-health");
        if daemon && last_link_health.elapsed() >= Duration::from_secs(8) {
            last_link_health = Instant::now();
            let dead: Vec<String> = conn
                .links
                .iter()
                .filter(|(_, l)| l.transport.as_ref().is_some_and(|t| !t.is_alive()))
                .map(|(pid, _)| pid.clone())
                .collect();
            for pid in dead {
                log.debug(&format!(
                    "tunlion: link to '{pid}' died, dropping so it can re-connect"
                ));
                // Drop first: its close releases a sync task parked in a write.
                conn.drop_link(&pid);
                sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                // Removing the mux is not ending its streams: every served
                // session holds its own Arc, so a bare remove left a remote
                // exec's stdin pipe open and its command running for as long
                // as the command liked (observed: five minutes of `sleep`
                // after the initiator was gone). End them, and detach the
                // shells this link carried so their idle reaper runs.
                #[cfg(feature = "pty-server")]
                crate::recv::servers::shell::retire_link(
                    &ports,
                    &pid,
                    &mut l2_muxes,
                    &mut pty_bindings,
                )
                .await;
            }
        }

        // LIVENESS OBSERVATION: a device with a live link is alive regardless of
        // traffic. Refresh lastSeen periodically for linked devices so an idle
        // but connected device never decays against its offline budget. This is
        // a PERIODIC OBSERVATION of link-up state, deliberately not an event
        // fired by message receipt (a traffic-driven refresh would reap healthy
        // quiet devices exactly the way xats reaped chief-ux).
        loop_budget.enter("liveness");
        if daemon && last_liveness_observe.elapsed() >= Duration::from_secs(8) {
            last_liveness_observe = Instant::now();
            let live: Vec<String> = conn
                .links
                .iter()
                // Present, not merely open: a relay link to a stopped or wiped
                // peer stays `is_alive()` while our own keepalive writes keep
                // succeeding, and touching it here kept that device "last seen
                // just now" forever. See daemon_ctl::peer_present.
                .filter(|(_, l)| {
                    l.transport.as_ref().is_some_and(|t| {
                        ports
                            .daemon
                            .peer_present(t.is_alive(), l.direct, t.heard_ms(), t.idle_ms())
                    })
                })
                .map(|(_, l)| l.shown().to_string())
                .collect();
            for who in live {
                let store = ports.store.clone();
                let who_owned = who.to_string();
                tokio::spawn(async move {
                    let _ = crate::sim_rt::run_blocking(move || {
                        store.devices_touch(&who_owned, None, None);
                    })
                    .await;
                });
            }
        }

        // SWEEP: mark lapsed delegated records whose effective deadline has
        // passed and which no observation revived. Runs every 30s; keeps the
        // record as evidence (option b, decided deliberately), EXCEPT an
        // ephemeral device's and an ended fleet sibling's, which are removed
        // (DeviceStore::devices_sweep_lapsed).
        loop_budget.enter("sweep");
        //
        // The sweep is a locked read-modify-write of devices.json with fsyncs
        // (and its backup), so it runs on a blocking thread and its result is
        // reported on a later pass. Run inline it held the loop for as long as
        // the disk took: busy passes of 1011 ms in this stretch on a daemon
        // that was never paused (chaos finding d5fc523a8b, O11), and 100 to
        // 220 ms per sweep with only the disk loaded.
        if sweep_job.as_ref().is_some_and(|j| j.is_finished()) {
            if let Some(Ok((lapsed, problem))) = match sweep_job.take() {
                Some(j) => Some(j.await),
                None => None,
            } {
                if lapsed > 0 {
                    log.say(&format!(
                        "{} {lapsed} device(s) lapsed or ended (offline past their budget, lease over, or removed by the owner)",
                        log.paint(Tone::Warn, log.glyph_warn())
                    ));
                }
                match problem {
                    Some(why) if !delisted_problem_said => {
                        delisted_problem_said = true;
                        log.critical(&format!("fleet: delisted-sibling store: {why}"));
                    }
                    Some(_) => {}
                    None => delisted_problem_said = false,
                }
            }
        }
        if daemon && sweep_job.is_none() && last_sweep.elapsed() >= Duration::from_secs(30) {
            last_sweep = Instant::now();
            let store = ports.store.clone();
            sweep_job = Some(tokio::task::spawn_blocking(move || {
                let lapsed = store.devices_sweep_lapsed(filament_id::now_secs());
                (lapsed, store.delisted_siblings_problem())
            }));
        }

        // WIREGUARD RECONCILE. On a timer, and deliberately NOT on an event.
        //
        // The first version hooked the moment a peer joined the L3 plane, which
        // is when its ANNOUNCE arrives. A link that starts relayed and upgrades
        // to direct upgrades AFTER that, so the hook saw the relay transport and
        // declined forever: the rig showed "DIRECT-CONNECT ok (route:
        // direct-quic)" in the same log as "WireGuard skipped". Reconciling on a
        // tick is order-independent, picks up a link that goes direct later, and
        // is idempotent, which an event hook can only approximate.
        //
        // Each attempt is spawned rather than awaited: the two ends rendezvous
        // on a QUIC bi-stream, so whichever side ticks first waits for the
        // other, and blocking the daemon loop on that would stall everything.
        loop_budget.enter("wg-reconcile");
        if daemon
            && last_wg_check.elapsed() >= Duration::from_secs(10)
            && host
                .settings_get_str("wireguard")
                .map(|v| v == "on" || v == "true")
                .unwrap_or(false)
        {
            last_wg_check = Instant::now();
            if let Some(l3) = l3.as_ref() {
                if ports.daemon.wg_usable() {
                    let ours = l3.my_addr().map(|a| a.to_string()).unwrap_or_default();
                    for (who, addr, t) in l3.peers_with_transport().await {
                        // Direct links only: WireGuard needs a real UDP endpoint
                        // to send to, and a relay link has none to name.
                        let Some(sa) = t.remote_addr() else { continue };
                        if t.quic_connection().is_none() {
                            continue;
                        }
                        if !ports.daemon.wg_claim_attempt(&addr.to_string()) {
                            continue; // already announced to this peer
                        }
                        let (pubkey, port) = match ports.daemon.wg_local_offer() {
                            Ok(v) => v,
                            Err(e) => {
                                ports.daemon.wg_release_attempt(&addr.to_string());
                                log.debug(&format!("  wg: cannot bring up the interface ({e})"));
                                continue;
                            }
                        };
                        let _ = sa;
                        // Straight down the peer's own transport: the control
                        // channel every other tunlion message uses.
                        let _ = t
                            .send_control(&json!({
                                "type": "wg-key",
                                "pubkey": pubkey,
                                "port": port,
                            }))
                            .await;
                        log.debug(&format!("  wg: announced our key to {who}"));
                    }
                }
            }
        }

        // ROUTE RECONCILE: re-evaluate installed routes on a timer, not only on
        // an inbound announce. The case that matters most is a peer going
        // SILENT, and a silent peer sends no announce, so an announce-driven
        // reconciler is deaf to exactly the event it most needs to hear. For an
        // exit node that gap is the difference between a stale entry and a
        // machine holding a default route into a tunnel nobody is carrying.
        loop_budget.enter("route-reconcile");
        if daemon && last_route_reconcile.elapsed() >= Duration::from_secs(15) {
            last_route_reconcile = Instant::now();
            if let Some(l3) = l3.as_ref() {
                l3.reconcile_routes().await;
            }
        }

        // RENEWAL: ask a primary to re-sign this device's certificate before it
        // expires. ON A TIMER, not only when a link comes up: a device that
        // stays connected for its whole certificate lifetime would otherwise
        // never re-check and would expire while online, which is exactly the
        // silent death renewal exists to prevent. Found by running it, not by
        // reading it: the link-up trigger alone left a live device dying.
        //
        // Cheap: `maybe_request_cert_renewal` returns immediately unless this
        // device is a fleet member whose certificate is in its last third, so
        // the common case is a few comparisons. It asks every live peer because
        // only a primary can answer and we do not know which one that is.
        loop_budget.enter("cert-renewal");
        if daemon && last_renewal_check.elapsed() >= Duration::from_secs(30) {
            last_renewal_check = Instant::now();
            let live: Vec<String> = conn
                .links
                .iter()
                .filter(|(_, l)| l.transport.as_ref().is_some_and(|t| t.is_alive()))
                .map(|(pid, _)| pid.clone())
                .collect();
            for pid in live {
                ports.identity.maybe_request_cert_renewal(&conn, &pid).await;
            }
        }

        // ROSTER (v1, owner-only): push the mesh roster over live links on a
        // membership change, a validity refresh, or a newly-established link.
        // Runs faster than the sweep so a new link gets the roster promptly.
        // The mint (a state-file write) and the pushes run off the loop; this
        // starts a round every 5 s and applies a finished one on any pass.
        loop_budget.enter("roster-push");
        if daemon {
            let due = last_roster_push.elapsed() >= Duration::from_secs(5);
            if due {
                last_roster_push = Instant::now();
            }
            conn.roster_maintenance(due);
        }

        // Daemon-managed mount health check: the host server owns the mount
        // table and the child processes; the loop only paces it.
        loop_budget.enter("mount-health");
        if daemon && last_mount_check.elapsed() >= Duration::from_secs(30) {
            last_mount_check = Instant::now();
            ports.daemon.mount_health_tick(host.as_ref()).await;
        }

        // Local discovery: dial remembered addresses of paired devices we have
        // no link to, for as long as the server is unreachable, and at start
        // (until 40 s) for any device signaling has not linked within the
        // online grace. Every 15 s.
        loop_budget.enter("lan-dial");
        if conn.lan.is_some()
            && last_lan_dial.map_or(lan_started.elapsed() >= Duration::from_millis(300), |t| t.elapsed() >= Duration::from_secs(15))
        {
            last_lan_dial = Some(Instant::now());
            // A temp-file write with an fsync: off the loop, one at a time.
            if let Some(l) = conn.lan.as_ref() {
                if lan_state_job.as_ref().is_none_or(|j| j.is_finished()) {
                    let (l, dir) = (l.clone(), host.config_dir());
                    lan_state_job = Some(tokio::task::spawn_blocking(move || l.write_state(&dir)));
                }
            }
            let offline = signaling_down_since.is_some();
            let since = lan_started.elapsed();
            if filament_transport::lan::may_dial(offline, since) && (offline || since < Duration::from_secs(40)) {
                let devices = host.devices_load();
                let own = lan_ownership(&ports, l3.as_ref(), &devices).await;
                let mut missing = 0;
                for (n, sec) in &devices {
                    if !conn.has_link_to(n) {
                        missing += 1;
                        conn.lan_dial(n, sec, false, &[], &own);
                    }
                }
                if offline && missing > 0 {
                    if let Some(l) = conn.lan.as_ref() {
                        l.query_soon();
                    }
                }
            }
        }

        // WARM-HOLD: periodically check for warm peers that need connections.
        // This keeps recently-used and explicitly configured peers connected
        // so `tunlion reach`/`ssh` is instant. Runs every 10s, daemon-only.
        loop_budget.enter("warm-hold");
        if daemon && last_warm_hold_tick.elapsed() >= Duration::from_secs(10) {
            last_warm_hold_tick = Instant::now();
            // Warm-all is the DEFAULT (auto-warm setting, opt-out). L3 forces it on:
            // the overlay routes over these links, opting out must not break L3.
            let auto_warm = l3.is_some() || host.settings_get_bool("auto-warm");
            let _ = conn.warm_hold_tick(auto_warm).await;
        }

        // C12 live-pairing: pick up devices paired AFTER we started (a separate
        // `tunlion pair` writes them into the shared store atomically). Re-read
        // every ~2s, subscribe to any channel we don't already watch, and feed
        // them into `devices` so the KnownPeer handler recognizes them. We never
        // re-subscribe existing channels or touch live links. Daemon-only: a
        // one-shot `recv`/`send` has a fixed roster for its short lifetime.
        loop_budget.enter("devices-scan");
        if daemon && (revocation_sweep_now || last_devices_scan.elapsed() >= Duration::from_secs(2))
        {
            last_devices_scan = Instant::now();
            // A fleet sibling whose certificate has run out loses its link on
            // this tick (the sweep below closes it), not on its next open.
            let now_s = identity::now_secs();
            if conn.links.values().any(|l| {
                l.is_sibling_link()
                    && l.identity_cert_expires.is_some_and(|e| e <= now_s)
            }) {
                revocation_sweep_now = true;
            }
            // Forget / revoke, live. Runs FIRST so a forgotten secret is out of
            // `devices` before anything below can re-add or dial it.
            let snap = ports.daemon.revocation_snapshot();
            if revocation_sweep_now || (snap.is_some() && snap != revocation_snap) {
                let invalidate = revocation_sweep_now;
                revocation_sweep_now = false;
                if snap.is_none() {
                    // A store that cannot be read is never "everything was
                    // forgotten"; the per-open gate fails closed on it anyway.
                    for req in revocation_waiters.drain(..) {
                        req.reply(&json!({ "ok": false, "error": "device store unreadable" }))
                            .await;
                    }
                } else {
                    revocation_snap = snap;
                    // An explicit forget/revoke is a lifecycle invalidation;
                    // a plain add/rename must not cancel the fleet's builds.
                    // The per-peer invalidation runs AFTER the doomed set and
                    // the store-dropped device secrets are known (below), so
                    // forgetting A cannot cancel or block B.
                    revoked_secrets.extend(ports.daemon.prune_to_store(&mut devices));
                    // Meeting places a now-revoked sibling brokered.
                    brokered.retain(|_, (sec, broker)| {
                        let keep = !ports.identity.device_cert_revoked(&broker.device_pub);
                        if !keep {
                            revoked_secrets.insert(sec.clone());
                        }
                        keep
                    });
                    if !revoked_secrets.is_empty() {
                        let gone: std::collections::HashSet<String> =
                            revoked_secrets.iter().map(|s| host.channel_of(s)).collect();
                        known_channels.retain(|c| !gone.contains(c));
                        let before = sess.channels.len();
                        sess.channels.retain(|c| !gone.contains(c));
                        if sess.channels.len() != before {
                            sess.invalidate();
                        }
                    }
                    let mut doomed: Vec<(String, String)> = Vec::new();
                    // Doomed links whose device is still KNOWN and was revoked
                    // (the owner's signed roster delisted the sibling, or its
                    // certificate ran out): told "device revoked". A link cut
                    // by a forget is "not recognized" even while the record is
                    // still visible mid-write (see `link_cut_reason`).
                    let mut cut_as_revoked: std::collections::HashSet<String> = Default::default();
                    let mut unrouted: Vec<String> = Vec::new();
                    let held_pairs = host.devices_load();
                    for (pid, l) in &conn.links {
                        let facts = crate::recv::revocation::LinkFacts {
                            // LAN device reservations are bindings too; a LAN
                            // fleet reservation exposes no device secret.
                            secret: l.device_secret(),
                            device_pub: l.identity_device_pub,
                        };
                        // Is this peer's key on the forget block? Read once:
                        // `forget` writes it before it drops the record.
                        let key_forgotten = l
                            .identity_device_pub
                            .as_ref()
                            .is_some_and(|p| ports.daemon.key_listed(p));
                        // Fleet auto-mesh: a sibling link is closed, not merely
                        // refused, when the owner withdrew the device (its
                        // roster no longer lists it) or its certificate ran
                        // out. Sibling links exist only because of that
                        // certificate, so nothing is left to carry.
                        let sibling_cut = crate::recv::revocation::sibling_link_must_close(
                            l.is_sibling_link(),
                            l.identity_device_pub.as_ref(),
                            l.identity_cert_expires,
                            identity::now_secs(),
                            &|p: &[u8; 32]| ports.identity.device_cert_revoked(p),
                        );
                        let held_pair_for_device = l.device_secret().is_some_and(|secret| {
                            held_pairs.iter().any(|(name, held)| {
                                !held.is_empty()
                                    && held == secret
                                    && host.device_cert_for(name).is_some_and(|cert| {
                                        Some(cert.device_pub) == l.identity_device_pub
                                    })
                            })
                        });
                        let revoked_identity_cut =
                            crate::recv::revocation::revoked_identity_must_close(
                                l.identity_device_pub.as_ref(),
                                held_pair_for_device,
                                &|p: &[u8; 32]| {
                                    ports.identity.device_cert_revoked(p)
                                        || ports.identity.device_tombstoned(p)
                                },
                            );
                        let close = sibling_cut
                            || revoked_identity_cut
                            || crate::recv::revocation::link_must_close(
                                &facts,
                                &revoked_secrets,
                                &|p: &[u8; 32]| ports.daemon.key_listed(p),
                            );
                        if close {
                            let secret_forgotten =
                                facts.secret.is_some_and(|s| revoked_secrets.contains(s));
                            if crate::recv::revocation::link_cut_reason(
                                secret_forgotten,
                                key_forgotten,
                            ) == crate::recv::revocation::LinkCut::Revoked
                            {
                                cut_as_revoked.insert(pid.clone());
                            }
                            doomed.push((pid.clone(), l.shown().to_string()));
                        } else if crate::recv::revocation::route_must_withdraw(
                            l.identity_device_pub.as_ref(),
                            &|p: &[u8; 32]| ports.identity.device_cert_revoked(p),
                        ) {
                            unrouted.push(pid.clone());
                        }
                    }
                    if invalidate {
                        conn.invalidate_peers(&doomed, &revoked_secrets);
                    }
                    forgotten_channels.extend(revoked_secrets.iter().map(|s| host.channel_of(s)));
                    revoked_secrets.clear();
                    brokered_pids.retain(|p, by| {
                        (conn.links.contains_key(p) || conn.direct_pending.contains_key(p))
                            && !ports.identity.device_cert_revoked(&by.device_pub)
                    });
                    // Tell each doomed peer WHY before the link goes: a peer
                    // mid-exec or mid-send otherwise sees only a dead link and
                    // reports "link died" (exit 6) for what is a refusal. The
                    // link leaves routing now; its transport stays open only
                    // until the peer acks the refusal or a bounded budget runs
                    // out, on a task, never in this loop (a write returning Ok
                    // is not delivery: the close would discard it).
                    for (pid, label) in &doomed {
                        let code = if cut_as_revoked.contains(pid) {
                            crate::refusal::Code::CertRevoked
                        } else {
                            crate::refusal::Code::Unrecognized
                        };
                        let refusal = crate::refusal::Refusal::new(code, None);
                        let mut f = json!({ "type": "link-revoked", "reason": refusal.reason });
                        refusal.annotate(&mut f);
                        conn.drop_link_after_refusal(pid, f);
                        l2_muxes.remove(pid);
                        fleet_pending.remove(pid);
                        fleet_verified.remove(pid);
                        fleet_standing.forget(pid);
                        fleet_deferred_offers.retain(|(p, _, _)| p != pid);
                        unrouted.push(pid.clone());
                        log.say(&format!(
                            "closed the link to '{label}': it was forgotten or revoked here"
                        ));
                    }
                    // Their served sync tasks, all at once under ONE join bound
                    // (SYNC_JOIN_BOUND, 5 s) for the whole doomed set: that is
                    // the longest this revocation can hold the loop. A task
                    // parked in a write on a cut transport is released by the
                    // closer's close at REFUSAL_ACK_BUDGET (2 s), inside it.
                    let doomed_pids: Vec<&str> = doomed.iter().map(|(p, _)| p.as_str()).collect();
                    sync_tasks.cancel_sync_for_pids(&doomed_pids, log.as_ref()).await;
                    // An overlay route is the one thing a revoked device keeps
                    // without opening anything, so it goes with the revocation
                    // (this is the explicit forget path `remove_by_pid` is for).
                    #[cfg(feature = "mesh")]
                    for pid in &unrouted {
                        l3_seen.remove(pid);
                        if let Some(m) = l3.as_ref() {
                            m.remove_by_pid(pid).await;
                        }
                    }
                    let _ = &unrouted;
                    let closed = doomed.len();
                    // Links to a device revoked IN PLACE stay up to carry the
                    // refusal; count them so `demote --to cut` can say so.
                    let refused = conn
                        .links
                        .values()
                        .filter(|l| {
                            crate::recv::revocation::route_must_withdraw(
                                l.identity_device_pub.as_ref(),
                                &|p: &[u8; 32]| ports.identity.device_cert_revoked(p),
                            )
                        })
                        .count();
                    for req in revocation_waiters.drain(..) {
                        req.reply(&json!({ "ok": true, "closed": closed, "refused": refused }))
                            .await;
                    }
                }
            }
            // Invitation ends are TIME, not store changes, so they are checked on
            // every scan rather than on a snapshot change: a link whose device's
            // invitation has ended loses its overlay route here (opens on it are
            // refused by the gate, and its open sessions are cut by the live
            // re-check in each serving loop).
            {
                let now = identity::now_secs();
                let ended: Vec<(String, String)> = conn
                    .links
                    .iter()
                    .filter(|(pid, _)| !expired_unrouted.contains(*pid))
                    .filter_map(|(pid, l)| {
                        let d = l.identity_device_pub?;
                        host.delegated_access_for(&d)
                            .filter(|a| a.expired(now))
                            .map(|_| (pid.clone(), l.shown().to_string()))
                    })
                    .collect();
                for (pid, label) in ended {
                    expired_unrouted.insert(pid.clone());
                    log.say(&format!(
                        "access for '{label}' ended (its invitation expired): refusing it from here on"
                    ));
                    #[cfg(feature = "mesh")]
                    {
                        l3_seen.remove(&pid);
                        if let Some(m) = l3.as_ref() {
                            m.remove_by_pid(&pid).await;
                        }
                    }
                }
                expired_unrouted.retain(|p| conn.links.contains_key(p));
            }
            let mut new_chans: Vec<String> = Vec::new();
            for (n, s) in host.devices_load() {
                let ch = host.channel_of(&s);
                if known_channels.insert(ch.clone()) {
                    log.say(&format!("new device '{n}' paired, now reachable"));
                    devices.push((n, s));
                    new_chans.push(ch);
                }
            }
            if !new_chans.is_empty() {
                // Fast-path emit now; the session digest carries the durable
                // subscription so a dropped emit self-repairs on the next tick.
                for ch in &new_chans {
                    if !sess.channels.contains(ch) {
                        sess.channels.push(ch.clone());
                    }
                }
                sess.emit(&sio, "subscribe", json!({ "channels": new_chans }))
                    .await;
            }
        }
        // #28: discharge any deferred peer-left whose channel has gone idle/dead.
        loop_budget.enter("reap");
        conn.reap_deferred();
        // Grace expired: decide these offers normally rather than hold them.
        // Re-injected with `__fleet_waited` so the deferral above does not catch
        // them a second time and park them forever.
        {
            let now = Instant::now();
            let due: Vec<_> = fleet_deferred_offers
                .iter()
                .filter(|(_, _, dl)| now > *dl)
                .cloned()
                .collect();
            fleet_deferred_offers.retain(|(_, _, dl)| now <= *dl);
            for (p, mut ov, _) in due {
                log.debug(&format!(
                    "fleet: offer from {p} waited out its grace unverified; deciding it"
                ));
                ov.value["__fleet_waited"] = serde_json::Value::Bool(true);
                let _ = tx.send(ov.into_event(&p));
            }
        }
        // Drop warm-bootstrap waiters whose peer never acked; the client's read
        // hits EOF and falls back to the cold establish.
        #[cfg(unix)]
        ports.daemon.reap_warm_bootstraps();
        // rung-1: direct attempt timed out → fall back to WebRTC (unchanged).
        // Unlike the sender call above, this receiver-side fallback routes
        // through maybe_adopt, so its ESTABLISH caller is indistinguishable
        // from ordinary adoption. Correlate DIRECT-FALLBACK with the following
        // ADOPT for the same peer; that sequence is not sound if peers recover
        // concurrently, so caller attribution alone is insufficient here.
        loop_budget.enter("direct-fallback");
        for (pid, info, (n, sec)) in conn.expired_direct() {
            conn.note_binding(&pid, (n.clone(), sec.clone()));
            let adopted = conn.maybe_adopt(&info, true).await.with_context(|| {
                format!("direct fallback adoption failed for peer {pid} on receive path")
            });
            peer_step(
                daemon,
                &pid,
                "direct fallback adoption",
                adopted,
                log.as_ref(),
            )?;
            if let Some(l) = conn.link_mut(&pid) {
                l.expected_secret = Some((n, sec));
            }
        }

        loop_budget.enter("l3-tick");
        #[cfg(feature = "mesh")]
        if daemon && last_l3_tick.elapsed() >= Duration::from_secs(1) {
            last_l3_tick = Instant::now();
            if let Some(m) = l3.as_ref() {
                if l3_status.is_ready() && !m.l3_live() {
                    l3_status = L3Status::down(
                        l3_mode_word(m.is_userspace()),
                        "the L3 endpoint stopped after it was reported ready",
                    );
                    l3_status_json = serde_json::to_value(&l3_status).unwrap_or_else(|_| {
                        json!({"state": "down", "mode": "none", "reason": "L3 endpoint lost"})
                    });
                }
                // Off the loop: inline, this tmp-write + fsync + rename every
                // second held the loop as long as the disk took (chaos
                // finding ccf732bf9d, O11: 1020 ms in reap on a daemon that was
                // never paused; 200 ms typical with only the disk loaded). A
                // tick whose previous write is still running is skipped; the
                // record's readers allow it 6 s.
                if l3_state_job.as_ref().is_none_or(|j| j.is_finished()) {
                    if let Ok(text) = serde_json::to_string(&l3_status) {
                        let host = host.clone();
                        l3_state_job =
                            Some(tokio::task::spawn_blocking(move || host.l3_state_report(&text)));
                    }
                }
            }
        }
        loop_budget.enter("expose-reload");
        if daemon && l3.is_some() && last_expose_tick.elapsed() >= Duration::from_secs(1) {
            last_expose_tick = Instant::now();
            ports.servers.reload_expose().await;
        }

        // C30 phase 3: state pings, each open link hears our transfer/away
        // truth every ~10s, so one-sided beliefs between PEERS can't persist.
        loop_budget.enter("state-ping");
        if last_state_ping.elapsed() >= Duration::from_secs(10) {
            last_state_ping = Instant::now();
            state_pings.retain(|pid, _| conn.links.contains_key(pid));
            for (pid, l) in &conn.links {
                if let Some(t) = &l.transport {
                    let mut transfers = serde_json::Map::new();
                    for ((p0, _), inc) in &st.by_sid {
                        if p0 == pid {
                            transfers.insert(
                                inc.id.clone(),
                                json!(inc.received.load(Ordering::Relaxed)),
                            );
                        }
                    }
                    let msg = json!({
                        "type": "state", "v": 1,
                        "transfers": Value::Object(transfers),
                        "trusted": l.trusted,
                        "away": false,
                    });
                    spawn_state_ping(&mut state_pings, pid, t.clone(), msg);
                }
            }
        }

        // G-k completion sweep (top-of-loop): see sweep_completed_streams.
        loop_budget.enter("completion-sweep");
        let mut swept_senders = sweep_completed_streams(
            st,
            &recv_lane,
            &conn,
            to_stdout,
            CompletionCtx {
                dir: &dir,
                output: &output,
                daemon,
                host: &host,
                log: &log,
                report: &report,
                delivery: &ports.env.delivery,
            },
        )
        .await?;

        // Gate-18 Mode B: recompute the completion flag AFTER the sweep, every
        // tick (never sticky). When true, a stuck/lost link is DROPPED in
        // on_stuck instead of re-established, see Conn::recv_done. Refreshing it
        // here, where `completed`/`by_sid` were just settled, makes the gate-2/
        // gate-11c fence exact: a mid-transfer link (by_sid non-empty) sees
        // recv_done=false and reconnects unchanged.
        conn.recv_done =
            protocol::recv_transfer_done(st.completed, keep_open, st.streams_idle());
        // WARM-HOLD: when a transfer completes, mark the peer as warm so we
        // proactively reconnect if the link drops.
        // Each completion records its own sender (`note_completed_transfer`),
        // and the sweep above returns the senders it finalized. Reading the
        // streams still in flight named nobody for a single transfer (the
        // finished stream was already gone) and the wrong peer with two.
        for name in swept_senders.drain(..) {
            conn.note_warm_use(&name);
        }
        if st.completed > 0 || !st.streams_idle() {
            st.ever_received = true; // a channel was up; Bug-5 wedge hint no longer applies
        }

        // P0 (GAP-1): bytes-moved STALL watchdog (RECEIVE side). The receiver is
        // the peer that visibly hangs at 0%: when an inbound transfer is in
        // flight (`by_sid` non-empty for a link) but no data byte has arrived
        // past the stall threshold, its transport's idle_ms() climbs. The
        // RECEIVER must also act so a direct-QUIC repair is SYMMETRIC, a fresh
        // authenticated QUIC connection needs both ends to re-dial. We emit
        // Ev::TransferStalled for each such link (liveness-gated), whose handler
        // re-arms this side's direct dial (rung c). The on-disk `.part` is kept,
        // so the resumed stream continues from the saved offset.
        loop_budget.enter("stall-watch");
        {
            // Per-link: in_flight = this peer has an inbound file mid-transfer
            // (a by_sid entry) OR a stall episode is already open for it (the
            // .part was flushed to disk mid-repair, so by_sid is momentarily
            // empty, detect_stall keeps the episode alive until fresh progress).
            let all_pids: Vec<String> = conn.links.keys().cloned().collect();
            for pid in all_pids {
                let in_flight = st.by_sid.keys().any(|(p, _)| *p == pid);
                // A dead channel is NOT a stall here: the sender owns
                // re-establishing it and this side answers its re-dial
                // (see `Conn::detect_stall`).
                if let Some(idle) = conn.detect_stall(&pid, in_flight, false) {
                    let transport_dead = conn
                        .transport_of(&pid)
                        .map(|t| t.is_dead())
                        .unwrap_or(false);
                    if transport_dead || conn.link_alive(&pid).await {
                        let _ = tx.send(Ev::TransferStalled(pid, idle));
                    } else {
                        conn.note_progress(&pid);
                    }
                }
            }
        }

        // P5 (GAP-6): relay->direct upgrade prober (receive side). The `up` daemon
        // acceptor is the canonical long-lived session, so the prober defaults ON
        // here. Probe for a direct path while serving on relay; verify-before-
        // upgrade cuts over only on a confirmed-stable direct standby.
        loop_budget.enter("upgrade-prober");
        conn.tick_upgrade_prober().await;

        // Gate-18 Mode B DETERMINISTIC repro hook: simulate the post-completion
        // FLAP that contention triggers in the wild (the sender's departure puts
        // the receiver's link into the C4 reconnect loop). Once everything is on
        // disk, force each surviving link to go stuck repeatedly, reset its
        // attempts (mirroring the real flap's attempts-reset, so MAX_ATTEMPTS
        // can never cap it) and re-inject Ev::Stuck. On the BASELINE (no fix)
        // on_stuck re-establishes → link persists → conn.links never empties →
        // hang to timeout (RC=124). WITH the fix on_stuck drops on recv_done →
        // links empties → no link to churn next tick → quiet-exit fires. Driven
        // at LOOP level (not inside on_stuck) so the A/B tests the fix, not
        // itself.
        loop_budget.enter("exit-checks");
        if conn.recv_done && test_hooks::churn_after_complete() {
            let churn: Vec<(String, u32)> = conn
                .links
                .iter()
                .map(|(pid, l)| (pid.clone(), l.generation))
                .collect();
            for (pid, generation) in churn {
                if let Some(l) = conn.links.get_mut(&pid) {
                    l.attempts = 0; // mirror the real flap: cap never accumulates
                                    // Tear the data channel down so on_stuck's is_connected()
                                    // guard sees a dead link and the Stuck isn't swallowed.
                    if let Some(p) = &l.peer {
                        p.close().await;
                    }
                }
                let _ = conn.tx.send(Ev::Stuck(pid, generation));
            }
        }

        // #28 exit reconciliation: once everything is received and the only links
        // left are ones held open purely for their deferred-drop reap (their
        // sender's signaling left AFTER the transfer finished), there is nothing
        // in flight to protect, exit promptly instead of paying the full
        // TUNLION_ADOPT_ACTIVE_MS deferral. Restores the pre-#28 prompt exit; an
        // in-progress reconnect keeps `by_sid` non-empty and so is unaffected.
        if st.completed > 0
            && !keep_open
            && st.streams_idle()
            && st.pending.is_empty()
            && !conn.links.is_empty()
            && conn.only_deferred_links()
        {
            log.say(&format!(
                "done ({} file{}).",
                st.completed,
                if st.completed == 1 { "" } else { "s" }
            ));
            let _ = sio.disconnect().await;
            return Ok(());
        }

        // Bug 2: the transfer is COMPLETE and the sender's link is fully GONE
        // (dropped via peer-left, or via the grace/Mode-B path when peer-left
        // was lost). With no live link and nothing left to fetch there is
        // nothing to wait for, exit at once instead of holding out the full
        // rejoin window (peer-left case) or the quiet-exit window (lost-peer-left
        // case). Fenced exactly like the exits above: by_sid empty + no pending
        // questions, so a mid-transfer reconnect (which keeps `by_sid`
        // non-empty) is untouched, and --keep-open still lingers by design.
        if st.completed > 0
            && !keep_open
            && st.streams_idle()
            && st.pending.is_empty()
            && conn.links.is_empty()
        {
            conn.rejoin.waiting_rejoin = None;
            conn.present.clear_sticky();
            log.say(&format!(
                "done ({} file{}).",
                st.completed,
                if st.completed == 1 { "" } else { "s" }
            ));
            let _ = sio.disconnect().await;
            return Ok(());
        }

        // G-k fallback: everything done, nobody attached, no questions
        // outstanding, if that holds quietly for the quiet-exit window (10s
        // default, TUNLION_QUIET_EXIT_SECS overrides), the peer-left we were
        // counting on for a clean exit never arrived; exit anyway. C30 ph2:
        // ALSO satisfied when the server's digest says the room is empty and
        // no room-independent (channel) link remains, lingering dead links
        // can't block the exit when the server knows nobody's there.
        // A fleet link is room-INDEPENDENT, exactly like a pair-channel link, so
        // it must count here too. It can lack a pair secret (WebRTC fallback), and
        // without this a daemon holding only fleet links would read as "alone" and
        // take the quiet-exit path while peers are connected.
        let digest_says_alone = digest_alone
            && conn.links.keys().all(|pid| {
                conn.links
                    .get(pid)
                    .map(|l| l.expected_secret.is_none() && l.lan_binding.is_none())
                    .unwrap_or(true)
                    && !fleet_pending.contains(pid)
                    && !fleet_verified.contains(pid)
            });
        // #28 Mode B: a dead link that keeps FLAPPING, on_stuck reconnect, or a
        // roster/session reconcile re-adopting the gone sender and re-arming
        // `expected_secret` so `digest_says_alone` never holds, must NOT block
        // this fallback once everything is received; `conn.links` may never
        // empty under churn (the RC=124 hang). Surgical: discriminate on link
        // HEALTH, not existence, a churning/reconnecting/dead link (never
        // `Ready`) does not block exit, but a healthy `Ready` link (e.g. a
        // bystander between two human-paced sends, gate 6) STILL does. So this is
        // a no-op for healthy peers, not a behaviour change, only a peer we've
        // lost contact with stops blocking. TUNLION_TEST_DISABLE_MODEB_DROP
        // restores the old links-gated behaviour so gate 18b proves the A/B
        // (baseline hangs, fix exits) with one binary.
        // A link whose transport is DEAD is not healthy whatever its presence
        // says. A direct QUIC link stays `Ready` after its peer is gone: the
        // sender ends its send half once the file is acked (the primary is then
        // `is_dead`), and nothing moves presence off `Ready` for a link that
        // simply stops. Gated on presence alone, a receiver whose sender vanished
        // over QUIC with its peer-left lost never quiet-exited (gate 18, RC=124
        // at 120 s, once same-host transfers stopped falling back to WebRTC).
        let no_healthy_link = conn.links.values().all(|l| {
            !matches!(l.presence, Presence::Ready)
                || l.transport.as_ref().is_none_or(|t| t.is_dead())
        });
        let links_clear = if !test_hooks::disable_modeb_drop() {
            no_healthy_link
        } else {
            conn.links.is_empty() || digest_says_alone
        };
        // A one-time CODE receive has exactly one sender, and the code is spent.
        // A CLI sender leaves when its files are acked, which ends us above; a
        // BROWSER sender keeps its tab (and link) open, so `links_clear` never
        // held and `tunlion receive <code>` sat after "verified, acked" until
        // someone pressed Ctrl-C (launch matrix B03). Once everything offered is
        // received and the link has been idle for the quiet window, the session
        // is over: the same quiet exit, with a line that says why.
        if let Some(why) = quiet_exit_reason(
            st.completed,
            keep_open,
            st.streams_idle() && st.pending.is_empty(),
            links_clear,
            // The Mode B test hook restores the old links-gated exit wholesale,
            // so gate 18b's baseline still proves the drop matters.
            code_only && !test_hooks::disable_modeb_drop(),
        ) {
            match last_quiet {
                None => last_quiet = Some(Instant::now()),
                Some(since) if since.elapsed() > quiet_window => {
                    log.say(&log.paint(Tone::Dim, why));
                    log.say(&format!(
                        "done ({} file{}).",
                        st.completed,
                        if st.completed == 1 { "" } else { "s" }
                    ));
                    let _ = sio.disconnect().await;
                    return Ok(());
                }
                Some(_) => {}
            }
        } else {
            last_quiet = None;
        }

        // Bounded challenge retry (recv/fleet_bind.rs): while a fleet link's
        // peer is not verified, re-send OUR nonce, the same value, on the
        // backoff. The peer answers every nonce with a hello, so one lost nonce
        // or one lost answer costs a backoff step, not the link's life. Runs on
        // ticks as well as events.
        if let Some(rv) = ports.identity.fleet_rv() {
            if !bind_challenge.is_empty() {
                let now = Instant::now();
                let due: Vec<String> = bind_challenge
                    .iter()
                    .filter(|(p, c)| {
                        let installed = conn.link(p.as_str()).map(|l| fleet_bind::Epoch {
                            generation: l.generation,
                            source: l.source,
                        });
                        fleet_bind::retry_allowed(c, installed, fleet_verified.contains(p.as_str()), now)
                            && (fleet_pending.contains(p.as_str())
                                || crate::recv::fleet::shaped_link(&conn, p.as_str(), Some(rv.as_str())))
                    })
                    .map(|(p, _)| p.clone())
                    .collect();
                for p in due {
                    let Some(t) = conn.transport_of(&p) else { continue };
                    if t.channel_binding().is_some() {
                        continue;
                    }
                    let Some(c) = bind_challenge.get_mut(&p) else { continue };
                    let n = c.note_retry(now);
                    let nonce = c.nonce.clone();
                    let sent = t
                        .send_control(&json!({
                            "type": "l3-nonce",
                            "nonce": base64::engine::general_purpose::STANDARD.encode(&nonce),
                        }))
                        .await
                        .is_ok();
                    fleet_step(
                        log.as_ref(),
                        daemon,
                        fleet_trace.as_deref(),
                        &conn,
                        &p,
                        "sent-nonce",
                        &format!(
                            "{}-{n} nonce={}",
                            if sent { "retry" } else { "retry-send-failed" },
                            nonce_prefix(&nonce)
                        ),
                        "dtls",
                        "none",
                    );
                }
            }
        }

        let Some((ev, event_source)) = ev else { continue };
        loop_budget.enter("fleet-gates");

        // A fleet verdict, a hello marker and a nonce all belong to the
        // TRANSPORT they were earned on. Links are dropped from several places
        // (health scan, zombie warm link, peer-left, revocation); trusting each
        // site to remember these sets let the periodic health scan keep a dead
        // link's `fleet_verified`, so a replacement that reused the peer id
        // skipped its hello and inherited the old transport's verdict. Retire
        // them centrally for any peer that no longer has a link, so every drop
        // path, including future ones, starts the replacement unverified.
        //
        // `fleet_pending` is the exception in what it is kept for. It is not a
        // verdict: it records that the peer was SEEN on the fleet channel, and
        // it only ever withholds (no route, offers wait, a hello is owed). The
        // presence that sets it starts the peer's WebRTC build OFF the loop, so
        // for a while the peer has a build or a direct attempt but no link yet.
        // Retiring it in that window lost the only evidence that a one-shot
        // dialer's transport-offer (no `ch`) may be answered: the offer was
        // buffered with no pending, the dialer got only an unbindable data
        // channel, and `tunlion shell <sibling>` over the fleet secret timed
        // out as "can't reach" whenever this end's sid sorted higher.
        fleet_pending.retain(|p| conn.connecting_or_linked(p));
        fleet_verified.retain(|p| conn.links.contains_key(p));
        fleet_standing.retain(|p| conn.links.contains_key(p));
        bind_ours.retain(|p, _| conn.links.contains_key(p));
        bind_theirs.retain(|p, _| conn.links.contains_key(p));
        bind_source.retain(|p, _| conn.links.contains_key(p));
        bind_resets.retain(|p, _| conn.links.contains_key(p));
        bind_epoch.retain(|p, _| conn.links.contains_key(p));
        bind_challenge.retain(|p, _| conn.links.contains_key(p));
        bind_retired.retain(|p, _| conn.links.contains_key(p));
        fleet_unverified_said.retain(|(p, _)| conn.links.contains_key(p));
        // Unverified watchdog, once per link: a fleet-shaped link that has been
        // up this long without a verified hello says what it is still waiting
        // on. Diagnostic only; it changes no state the handshake reads.
        if let Some(rv) = ports.identity.fleet_rv() {
            let stale: Vec<(String, u32, u64)> = conn
                .links
                .iter()
                .filter(|(p, _)| !fleet_verified.contains(*p))
                .filter_map(|(p, l)| {
                    let age = l.established_at?.elapsed().as_secs();
                    (age >= FLEET_UNVERIFIED_SAY_SECS
                        && !fleet_unverified_said.contains(&(p.clone(), l.generation)))
                    .then(|| (p.clone(), l.generation, age))
                })
                .collect();
            for (p, generation, age) in stale {
                if !crate::recv::fleet::shaped_link(&conn, &p, Some(rv.as_str())) {
                    continue;
                }
                fleet_unverified_said.insert((p.clone(), generation));
                let t = conn.transport_of(&p);
                let exporter = t.as_ref().is_some_and(|t| t.channel_binding().is_some());
                let dc = t
                    .as_ref()
                    .is_some_and(|t| t.as_any().is::<net::DataChannelTransport>());
                let fps = if dc && !exporter {
                    link_fingerprints(&conn, &p).await.is_some()
                } else {
                    true
                };
                let waiting = if t.is_none() {
                    "transport"
                } else if !exporter && !bind_theirs.contains_key(&p) {
                    "theirs"
                } else if !fps {
                    "fps"
                } else if !exporter && !bind_ours.contains_key(&p) {
                    "exporter"
                } else {
                    "peer-hello"
                };
                let src = conn
                    .link(&p)
                    .map(|l| format!("{:?}", l.source))
                    .unwrap_or_else(|| "none".into());
                let line = format!(
                    "fleet unverified for {age}s: waiting on {waiting} pid={p} gen={generation} src={src}"
                );
                if daemon {
                    log.say(&line);
                } else {
                    log.debug(&line);
                }
                fleet_trace_append(fleet_trace.as_deref(), &line);
            }
        }
        fleet_deferred_offers.retain(|(p, _, _)| conn.links.contains_key(p));

        // C23: questions from links that died (supersede/peer-left) are
        // moot, the sender re-offers on its new link. Purge them so a 'y'
        // can never accept a ghost (the duplicate-stream ENOENT crash).
        if !st.pending.is_empty() {
            let front_id = st.pending.front().map(|(_, v)| v.value["id"].clone());
            st.pending.retain(|(p, _)| conn.links.contains_key(p));
            if st.pending.front().map(|(_, v)| v.value["id"].clone()) != front_id {
                conn.present.clear_sticky();
                if let Some((qpid, qv)) = st.pending.front() {
                    let s = conn.link(qpid).map(|l| l.name.clone()).unwrap_or_default();
                    {
                        let q = offer_question(
                            log.as_ref(),
                            &s,
                            qv.value["name"].as_str().unwrap_or("file"),
                            qv.value["size"].as_u64().unwrap_or(0),
                            paired,
                        );
                        log.say(&q); // permanent: a new question fronted (C25)
                        front_question(conn.present.as_ref(), log.as_ref(), &q, true);
                        st.question_shown = Instant::now();
                    }
                } else {
                    st.question_open
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }

        loop_budget.enter("handler");
        match ev {
            // A sid left a channel we watch: forget it from the roster so
            // warm-hold never dials a departed instance (see on_known_peer_left).
            Ev::KnownPeerLeft(v) => {
                conn.on_known_peer_left(&v);
            }
            // A warm-reuse open found this held link black-holing new streams
            // (zombie: alive at QUIC, dead for data). Drop it so the proactive
            // re-connect forms a fresh, healthy held link and warm-reuse goes
            // back to instant. Live DATA links are untouched (each ssh/pty op
            // rides its own stream; the dropped link had no working stream).
            Ev::DropLink(pid) => {
                if conn.links.contains_key(&pid) {
                    log.debug(&format!(
                        "tunlion: dropping zombie warm link to '{pid}' (black-holed a stream)"
                    ));
                    // Drop first: its close releases a sync task parked in a write.
                    conn.drop_link(&pid);
                    sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                    #[cfg(feature = "pty-server")]
                    crate::recv::servers::shell::retire_link(
                        &ports,
                        &pid,
                        &mut l2_muxes,
                        &mut pty_bindings,
                    )
                    .await;
                    // CONTINUITY: do NOT retract the L3 route here. A dropped link
                    // is almost always followed by a repair (a fresh transport for
                    // the same peer), whose add_peer atomically swaps the route. If
                    // we retracted now, the overlay IP would be briefly unroutable
                    // and a live ssh/L3 session could reset across the repair. The
                    // stale route just drops datagrams (the inner TCP pauses) until
                    // the swap. The cached announce is dropped so the peer's next
                    // announce is treated fresh.
                    #[cfg(feature = "mesh")]
                    l3_seen.remove(&pid);
                    // Fleet auto-mesh: forget this peer's verification too. A
                    // reconnect gets a NEW sid and must re-prove its certificate
                    // on the new link's binding, so carrying the old sid's verdict
                    // forward would be exactly the stale-trust bug the channel
                    // binding exists to prevent.
                    fleet_pending.remove(&pid);
                    fleet_verified.remove(&pid);
                    fleet_standing.forget(&pid);
                    // Deferred offers die with the link that carried them. A new
                    // link must re-prove on a NEW binding, so replaying an offer
                    // buffered under the old one is precisely the stale-trust bug
                    // the channel binding exists to prevent.
                    fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                    // A new link gets a NEW challenge. Carrying the old nonce
                    // forward would let a message captured on the previous link
                    // verify on this one, which is the whole thing the binding
                    // exists to stop.
                    bind_ours.remove(&pid);
                    bind_theirs.remove(&pid);
                    bind_source.remove(&pid);
                    bind_epoch.remove(&pid);
                    bind_challenge.remove(&pid);
                    bind_retired.remove(&pid);
                }
            }
            Ev::PairMatched(v) => {
                claim_in_flight = false;
                claim_held_room = None; // the desire moves to the matched room
                let room = v["room"].as_str().unwrap_or_default().to_string();
                log.say(&format!(
                    "  {} code accepted, joining sender",
                    log.paint(Tone::Ok, log.glyph_ok())
                ));
                sess.room = Some(room.clone()); // C30: desire moves; session repairs if the join dies
                sess.touch();
                sess.emit(
                    &sio,
                    "join",
                    json!({ "room": room, "name": ports.env.display_name, "uid": my_uid }),
                )
                .await;
            }
            // C30: server confirmed our session digest. Phase 2: reconcile
            // the roster it carries, missed peer-joined/left self-correct.
            Ev::Synced(v) => {
                let synced = sess.on_synced(&v);
                // The server's channel cap truncated what we sent: the session
                // stays unconfirmed (slow re-sync) and this must be seen, since
                // a cut enrollment channel means no device can enroll.
                if let Some(w) = sess.take_channel_warning() {
                    log.critical(&format!(
                        "  {} {}",
                        log.paint(Tone::Warn, log.glyph_warn()),
                        log.paint(Tone::Warn, &w)
                    ));
                }
                if let Some(roster) = synced {
                    // Take the flag before any reconcile work: exactly the first
                    // digest on a fresh signaling sid is exempt from absence
                    // counting (adoption below still runs, so a new sid is
                    // picked up immediately).
                    let digest_fresh = std::mem::take(&mut digest_epoch_fresh);
                    let channel_peers = roster.channel_peers;
                    let channel_present: std::collections::HashSet<String> = channel_peers
                        .iter()
                        .filter_map(|p| p["id"].as_str().map(String::from))
                        .collect();
                    // Channel subscriptions are independent of room membership.
                    // Re-adopt missed known-peer pushes and reap known links that
                    // remain absent from two consecutive channel rosters.
                    // Re-adopting dials on a held secret: check it against the
                    // store first, as the known-peer arm does.
                    let gone = ports.daemon.prune_to_store(&mut devices);
                    if !gone.is_empty() {
                        revoked_secrets.extend(gone);
                        revocation_sweep_now = true;
                    }
                    for p in &channel_peers {
                        if host.is_self_uid(&conn.my_uid, p["uid"].as_str()) {
                            continue;
                        }
                        if let Some((name, secret)) = devices.iter().find(|(_, s)| {
                            host.channel_of(s) == p["channel"].as_str().unwrap_or_default()
                        }) {
                            let pid = p["id"].as_str().unwrap_or_default().to_string();
                            let (name, secret) = (name.clone(), secret.clone());
                            conn.start_direct(&pid, &name, &secret).await;
                            // Channel-digest recovery remains intentionally outside
                            // the room give-up suppression scope.
                            let r = conn.maybe_adopt(p, true).await;
                            peer_step(daemon, &pid, "channel-digest adoption", r, log.as_ref())?;
                            if let Some(l) = conn.link_mut(&pid) {
                                l.expected_secret = Some((name, secret));
                            }
                        } else if let Some(uk) = host.user_key() {
                            let enroll_channel =
                                ports.identity.enroll_channel(&uk.public_key_bytes());
                            if p["channel"].as_str() == Some(enroll_channel.as_str()) {
                                let r = conn.maybe_adopt(p, true).await;
                                let pid = p["id"].as_str().unwrap_or_default();
                                peer_step(
                                    daemon,
                                    pid,
                                    "enrollment-digest adoption",
                                    r,
                                    log.as_ref(),
                                )?;
                            }
                        }
                    }
                    // The channel surface speaks only about channel-owned
                    // links. A room-sourced link is legitimately absent from
                    // `channel_peers`; passing it here (and calling
                    // `digest_present`) cleared its room clock every digest and
                    // made its bounded grace eternal.
                    let channel_links: Vec<(String, Option<bool>)> = conn
                        .links
                        .iter()
                        .map(|(pid, link)| {
                            let channel_link = link
                                .expected_secret
                                .as_ref()
                                .map(|(_, secret)| {
                                    sess.channels
                                        .iter()
                                        .any(|ch| ch == &host.channel_of(secret))
                                })
                                .unwrap_or(false);
                            let present = channel_link.then(|| channel_present.contains(pid));
                            (pid.clone(), present)
                        })
                        .collect();
                    let mut channel_gone = Vec::new();
                    for (pid, present) in channel_links {
                        let Some(present) = present else {
                            // Not channel-owned: clear only a stale channel miss
                            // count. Its room clock belongs to the room loop and
                            // must survive this pass.
                            conn.clear_digest_absent(crate::conn::DigestSurface::Channel, &pid);
                            continue;
                        };
                        if conn.digest_note(
                            &pid,
                            crate::conn::DigestSurface::Channel,
                            present,
                            digest_fresh,
                        ) {
                            channel_gone.push(pid);
                        } else if !present && !digest_fresh {
                            log.debug(&format!(
                                "tunlion: '{}' missing from channel digest, link still live; deferring drop",
                                conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default()
                            ));
                        }
                    }
                    for pid in channel_gone {
                        let name = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                        // Drop first: its close releases a sync task parked in a write.
                        conn.drop_link(&pid);
                        sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                        // A stale duplicate of a peer that is still linked is
                        // housekeeping, not a departure: it printed "ok alpha
                        // ○ alpha left (channel digest reconcile), still listening", one
                        // peer both present and gone, with an internal reason.
                        if crate::conn::departure_is_news(
                            &name,
                            conn.links.values().map(|l| l.name.as_str()),
                        ) {
                            log.say(&conn.roster(
                                &pid,
                                "○",
                                Tone::Dim,
                                "left, still listening",
                                &name,
                            ));
                        } else {
                            log.debug(&format!("dropped a stale duplicate link to '{name}' (channel digest reconcile)"));
                        }
                    }
                    let peers = roster.peers;
                    digest_alone = peers.is_empty();
                    let present: std::collections::HashSet<String> = peers
                        .iter()
                        .filter_map(|p| p["id"].as_str().map(String::from))
                        .collect();
                    // unknown in digest → a peer-joined we never received
                    for p in &peers {
                        let id = p["id"].as_str().unwrap_or_default();
                        if !id.is_empty() && !conn.links.contains_key(id) {
                            log.debug(&log.paint(
                                Tone::Dim,
                                "  (digest: adopting a peer we never heard join)",
                            ));
                            let r = conn.maybe_adopt_from(p, true, AdoptSource::Digest).await;
                            peer_step(daemon, id, "digest adoption", r, log.as_ref())?;
                        }
                    }
                    // known room-sourced link absent ×2 → a peer-left we
                    // never received (channel-introduced links are exempt:
                    // room-independent by design)
                    // Room surface: only room-sourced links. Channel-introduced
                    // links (pair/fleet) are room-independent and are judged by
                    // the channel loop above.
                    let room_links: Vec<(String, Option<bool>)> = conn
                        .links
                        .iter()
                        .map(|(pid, l)| {
                            // "Channel-introduced" is the property that matters
                            // here, and `expected_secret.is_some()` was only ever
                            // a PROXY for it: true while every channel link
                            // carried a pair secret. A fleet link is
                            // channel-introduced and secretless, so the proxy
                            // reads it as room-sourced, finds it absent from the
                            // room roster, and reaps it after two digest ticks.
                            // Test the property directly instead of the proxy.
                            let channel_introduced = l.expected_secret.is_some()
                                || l.lan_binding.is_some()
                                || fleet_pending.contains(pid)
                                || fleet_verified.contains(pid);
                            let present = (!channel_introduced).then(|| present.contains(pid));
                            (pid.clone(), present)
                        })
                        .collect();
                    let mut gone: Vec<String> = Vec::new();
                    for (pid, present) in room_links {
                        let Some(present) = present else {
                            // Not room-owned: only a stale room count may be
                            // cleared, never the channel surface's clock.
                            conn.clear_digest_absent(crate::conn::DigestSurface::Room, &pid);
                            continue;
                        };
                        if conn.digest_note(
                            &pid,
                            crate::conn::DigestSurface::Room,
                            present,
                            digest_fresh,
                        ) {
                            gone.push(pid);
                        } else if !present && !digest_fresh {
                            log.debug(&format!(
                                "tunlion: '{}' missing from room digest, link still live; deferring drop",
                                conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default()
                            ));
                        }
                    }
                    for pid in gone {
                        let name = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                        // Drop first: its close releases a sync task parked in a write.
                        conn.drop_link(&pid);
                        sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                        // A stale duplicate of a peer that is still linked is
                        // housekeeping, not a departure: it printed "ok alpha
                        // ○ alpha left (digest reconcile), still listening", one
                        // peer both present and gone, with an internal reason.
                        if crate::conn::departure_is_news(
                            &name,
                            conn.links.values().map(|l| l.name.as_str()),
                        ) {
                            log.say(&conn.roster(
                                &pid,
                                "○",
                                Tone::Dim,
                                "left, still listening",
                                &name,
                            ));
                        } else {
                            log.debug(&format!(
                                "dropped a stale duplicate link to '{name}' (digest reconcile)"
                            ));
                        }
                    }
                    // The roster itself: a sid absent from two digests is gone
                    // even when its known-peer-left was lost.
                    conn.prune_roster_absent(&channel_present, &present);
                }
            }
            // C29: a code minted in-session (`pair` typed into up).
            Ev::PairCode(v) => {
                let c = v["code"].as_str().unwrap_or("?");
                conn.present.clipboard(c);
                log.say("");
                log.say(&format!(
                    "      {}",
                    log.paint(Tone::Brand, &c.to_uppercase())
                ));
                log.say("");
                log.say(&log.paint(
                    Tone::Dim,
                    "  say it aloud; they type it in the web app or `tunlion join <code>` / one claim / 10 min",
                ));
            }
            Ev::PairUsed(_) => {
                log.say(&log.paint(Tone::Dim, "  code claimed, connecting..."));
            }
            Ev::PairError(v) => {
                let why = v["error"].as_str().unwrap_or("?").to_string();
                // The server distinguishes (additively) a dead creator from a
                // typo'd/expired code, say the actionable thing for each.
                let hint = match v["why"].as_str() {
                    Some("sender-gone") => {
                        "the sender who made that code already left, ask them for a fresh one"
                            .to_string()
                    }
                    _ => format!("{why}, codes burn after one use and expire after 10 min"),
                };
                if code.is_some() && conn.links.is_empty() && st.completed == 0 {
                    // started WITH a code that failed: nothing else to do
                    bail!("code rejected: {hint}");
                }
                // a TYPED claim failing must not kill a listening session
                paired = false;
                claim_in_flight = false;
                // Listening again: assert the room released for the claim.
                sess.resume_room(claim_held_room.take());
                log.say(&format!(
                    "  {} code rejected: {hint}; still listening",
                    log.paint(Tone::Err, log.glyph_err()),
                ));
            }
            Ev::Welcome(v) => {
                if let Some(id) = v["id"].as_str() {
                    conn.my_id = id.to_string();
                }
                // P5 (GAP-6): a fresh welcome (signaling reconnect) may mean the
                // network just changed under us, re-probe relay-committed peers for
                // a direct path immediately instead of waiting out the backoff.
                conn.reprobe_on_network_event();
                if let Some(peers) = v["peers"].as_array() {
                    for p in peers {
                        let r = conn.maybe_adopt(p, true).await;
                        let pid = p["id"].as_str().unwrap_or_default();
                        peer_step(daemon, pid, "welcome adoption", r, log.as_ref())?;
                    }
                }
                // C30 (dissolves the C28 belt): a welcome means a fresh sid,
                // everything sid-keyed (subscriptions, lease) died with the
                // old one. Invalidate; the next tick re-asserts everything.
                // The digest window also restarts: the first Synced on this
                // sid cannot prove absence while the peer re-subscribes.
                sess.invalidate();
                digest_epoch_fresh = true;
                conn.reset_digest_reconcile();
            }
            Ev::KnownPeer(v) => {
                // Test-only raw offer-first gate: do not let the announcer's
                // KnownPeer create/adopt a link ahead of the browser's SDP.
                if crate::test_hooks::suppress_known_peer() {
                    continue;
                }
                if host.is_self_uid(&conn.my_uid, v["uid"].as_str()) {
                    continue; // our own sender/daemon shares these channels
                }
                // A code receive dials only the code's holder (see code_only).
                if code_only {
                    continue;
                }
                // Dialing on a held secret is admitting it (a direct link is born
                // trusted on that MAC), so match against the store as it is NOW,
                // not as it was at start: a forgotten device must not be dialed.
                let gone = ports.daemon.prune_to_store(&mut devices);
                if !gone.is_empty() {
                    revoked_secrets.extend(gone);
                    revocation_sweep_now = true;
                }
                if let Some((n, sec)) = devices
                    .iter()
                    .find(|(_, s)| host.channel_of(s) == v["channel"].as_str().unwrap_or(""))
                {
                    let pid = v["id"].as_str().unwrap_or_default().to_string();
                    // WARM-HOLD: a known peer just came online. Under auto-warm, adopt it
                    // into the auto tier NOW (don't wait up to 10s for the tick) and clear
                    // any dormancy/backoff so the reconnect loop owns it from t=0. The
                    // start_direct/maybe_adopt below already dial immediately; this makes
                    // warm-hold RETRY if that first dial fails or the link later drops.
                    // Do NOT add to recent-LRU (that's for ACTUAL use only).
                    let auto_warm = l3.is_some() || host.settings_get_bool("auto-warm");
                    if auto_warm {
                        conn.warm_hold.auto.insert(n.clone());
                    }
                    if conn.warm_hold.should_connect(n) {
                        conn.warm_hold.resume(n);
                        // Pull the next warm tick forward: the event loop wakes at least every
                        // 2s (next_ev timeout, :8957-8960), so a failed eager dial is retried
                        // within ~2s instead of ~10s.
                        last_warm_hold_tick = Instant::now()
                            .checked_sub(Duration::from_secs(10))
                            .unwrap_or_else(Instant::now);
                    }
                    // Only announce a FRESH connect. The server re-pushes the
                    // known-peer roster on every (re)subscribe and C30 sync tick, so
                    // a peer we already hold a link to (or are already dialing) would
                    // otherwise reprint "appeared, connecting" on a loop, reading
                    // like a flap even though `start_direct` below no-ops for an
                    // existing link (start_direct_inner early-return). A real
                    // reconnect removes the link first, so it still announces.
                    let fresh =
                        !conn.links.contains_key(&pid) && !conn.direct_pending.contains_key(&pid);
                    // Also re-announce if the existing link's transport is dead
                    let link_dead = conn
                        .links
                        .get(&pid)
                        .and_then(|l| l.transport.as_ref())
                        .map(|t| t.is_dead())
                        .unwrap_or(false);
                    if fresh || link_dead {
                        log.say_folded(&format!("known device '{n}' appeared, connecting"));
                        // NOT a sighting. This is the server's roster, which it
                        // re-pushes on every (re)subscribe and sync tick, and
                        // which can still carry a session the device no longer
                        // has (a reset device, a killed daemon not yet timed
                        // out). Touching lastSeen here kept a wiped device at
                        // "last seen just now" while `add`, reading the same
                        // record a minute later, said "1m ago". lastSeen moves
                        // only on a link whose peer is demonstrably present
                        // (daemon_ctl::peer_present, the liveness observation).
                    } else {
                        log.trace(&format!(
                            "known device '{n}' re-announced (link already up)"
                        ));
                    }
                    // rung-1: known device = both CLIs; try direct QUIC first.
                    let (n, sec) = (n.clone(), sec.clone());
                    conn.start_direct(&pid, &n, &sec).await;
                    let r = conn.maybe_adopt(&v, true).await;
                    peer_step(daemon, &pid, "known-device adoption", r, log.as_ref())?;
                    if let Some(l) = conn.link_mut(&pid) {
                        l.expected_secret = Some((n.clone(), sec.clone()));
                    }
                } else if v["channel"].as_str().is_some_and(|c| {
                    forgotten_channels.contains(c)
                        || revoked_secrets.iter().any(|s| host.channel_of(s) == c)
                }) {
                    // A device forgotten here, dialing the meeting place it still
                    // finds us on: tell it, rather than leave it waiting.
                    //
                    // A stale link for that peer must NOT swallow the answer:
                    // the peer is waiting for it, and the truth does not change
                    // because we still hold a link to it.
                    if let Some(pid) = v["id"].as_str().filter(|p| !p.is_empty()) {
                        let has_link = conn.links.contains_key(pid);
                        if refuse_forgotten_dial(false, has_link, true) {
                            refuse_unrecognized_dial(&sio, pid, log.as_ref()).await;
                        }
                    }
                } else if let Some((sec, broker)) =
                    brokered.get(v["channel"].as_str().unwrap_or("")).cloned()
                {
                    // A meeting place opened by a sibling revoked since is closed,
                    // not honoured (the sweep also drops it from `brokered`).
                    if ports.identity.device_cert_revoked(&broker.device_pub) {
                        log.debug("brokered meeting place refused: its broker is revoked");
                        revocation_sweep_now = true;
                        continue;
                    }
                    // A peer arrived on a meeting place we were TOLD about over a
                    // certificate-verified link. Exactly one other party is
                    // expected here, and the brokered secret proves it the same
                    // way a pair secret proves a paired device, so this joins the
                    // ordinary known-device path rather than the fleet one.
                    //
                    // That is the whole point of brokering: the one-shot never has
                    // to work out which of several siblings is the target, because
                    // only the target was ever given the address.
                    let pid = v["id"].as_str().unwrap_or_default().to_string();
                    if pid.is_empty() {
                        continue;
                    }
                    // Dialed (and so filed) under the BROKER's proven name, never
                    // the name this peer announces: a one-shot that called itself
                    // after a device holding grants used to be filed as that
                    // device (revocation_live::brokered_dial_name).
                    let name = crate::recv::revocation::brokered_dial_name(&broker);
                    brokered_pids.insert(pid.clone(), broker.clone());
                    conn.start_direct(&pid, &name, &sec).await;
                    let r = conn.maybe_adopt(&v, true).await;
                    peer_step(daemon, &pid, "brokered adoption", r, log.as_ref())?;
                    if let Some(l) = conn.link_mut(&pid) {
                        l.expected_secret = Some((name, sec));
                        if l.transport.is_some() {
                            crate::recv::revocation::bind_brokered_link(l, &broker);
                        }
                    }
                } else if fleet_presence_allowed(
                    ports
                        .identity
                        .is_fleet_channel(v["channel"].as_str().unwrap_or("")),
                ) {
                    // Fleet auto-mesh: a device is present on our fleet meeting
                    // point. We hold NO pair secret for it, so this is the
                    // secretless presence path (same shape as the enrollment
                    // channel below): dial now, prove identity with the
                    // certificate once the link is up. Until `fleet-hello`
                    // verifies, the link is in `fleet_pending` and authorizes
                    // nothing.
                    let pid = v["id"].as_str().unwrap_or_default().to_string();
                    if !pid.is_empty() && !fleet_verified.contains(&pid) {
                        fleet_pending.insert(pid.clone());
                    }
                    // Dial direct-QUIC keyed by the fleet secret. It must be
                    // direct, not the WebRTC fallback: only a direct link exposes
                    // an RFC-5705 channel binding, and fleet-hello is bound to it
                    // (net.rs channel_binding() returns None). And both ends are
                    // daemons, so without an explicit dial nobody connects at all
                    // (maybe_adopt only prepares to ACCEPT).
                    // GLARE: both ends see each other on the fleet channel, so
                    // both would dial, collide, and supersede each other forever.
                    // Measured before this guard: 1 verify, 10 drops, never
                    // settling, which reads downstream as "peer unreachable" while
                    // a link is visibly present. Pick ONE dialer deterministically;
                    // both sides run the same comparison and get opposite answers,
                    // so exactly one dials and the other accepts.
                    if conn.my_id < pid {
                        if let Some(rv) = ports.identity.fleet_rv() {
                            // Bounded: one arm per peer per window. The roster
                            // is re-pushed on every sync tick, and each arm
                            // starts a direct attempt that can be retired into
                            // the bounded retirement drain.
                            let now = Instant::now();
                            if fleet_arm_blocked_by_pair_link(&conn, &pid, &devices) {
                                log.debug(&format!(
                                    "fleet: arm for {pid} skipped, it is a live pair link"
                                ));
                            } else if fleet_arm_allowed(
                                fleet_arm_at.get(&pid).copied(),
                                now,
                                FLEET_ARM_COOLDOWN,
                            ) {
                                fleet_arm_at.insert(pid.clone(), now);
                                conn.start_direct_fleet(&pid, &rv).await;
                            } else {
                                log.debug(&format!(
                                    "fleet: arm for {pid} skipped, armed recently"
                                ));
                            }
                        }
                    }
                    let r = conn.maybe_adopt(&v, true).await;
                    peer_step(daemon, &pid, "fleet adoption", r, log.as_ref())?;
                } else if let Some(uk) = host.user_key() {
                    // Enrollment channel: an ephemeral device appeared on
                    // enroll_channel(own_owner_pub). Dial it (channel-presence
                    // path, no room-join) so the auth-key handshake can run.
                    let ek = ports.identity.enroll_channel(&uk.public_key_bytes());
                    if v["channel"].as_str() == Some(&ek) {
                        let pid = v["id"].as_str().unwrap_or_default().to_string();
                        if !conn.links.contains_key(&pid) && !conn.direct_pending.contains_key(&pid)
                        {
                            log.debug("enrollment peer appeared on channel, dialing");
                        }
                        let r = conn.maybe_adopt(&v, true).await;
                        peer_step(daemon, &pid, "enrollment adoption", r, log.as_ref())?;
                    }
                }
            }
            Ev::PeerJoined(v) => {
                let had_partials = !st.by_sid.is_empty();
                let r = conn.maybe_adopt(&v, true).await;
                let pid = v["id"].as_str().unwrap_or_default();
                let now_active = peer_step(daemon, pid, "peer-joined adoption", r, log.as_ref())?;
                if now_active.unwrap_or(false) && had_partials {
                    // Stale per-link sid routing dies with the old link; the
                    // .part files live on and the sender's resume re-offers.
                    st.park_all(&host);
                }
            }
            Ev::Signal(v) => {
                if conn.stage_signal(&v) { continue; }
                let from = v["from"].as_str().unwrap_or_default().to_string();
                let data = v["data"].clone();
                // A browser's PeerLink sends its transport hint BEFORE any SDP.
                // Apply it here, in the same ordered signal path as the offer,
                // so the direct-QUIC wait is cancelled and the WebRTC responder
                // is built immediately instead of after DIRECT_BUDGET.
                if data["type"].as_str() == Some("transport-hint") {
                    conn.accept_transport_hint(&from, &data).await;
                    continue;
                }
                // rung-1: a relayed transport-offer carries the peer's direct
                // candidates, start the simultaneous-open + auth race.
                if data["type"].as_str() == Some("transport-offer") {
                    let cands: Vec<String> = data["addrs"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    let srflx = data["srflx"].as_str().map(String::from);
                    // #237: peer's server-asserted candidate + protocol version
                    // (see the send-side handler; absent `proto` means older build).
                    let peer_server_public = data["server_public"].as_str().map(String::from);
                    let peer_proto = data["proto"].as_u64().unwrap_or(1).clamp(1, 255) as u8;
                    // If we're on the code path and this peer hasn't authenticated yet,
                    // buffer the transport-offer until PAKE completes. Otherwise
                    // on_transport_offer would find no DirectPending (no secret) and
                    // silently drop the offer, causing the QUIC race to fail.
                    if recv_code_path && !recv_pake_done {
                        recv_pending_direct
                            .insert(from.clone(), (cands, srflx, peer_server_public, peer_proto));
                        log.debug(&format!("buffering pre-auth transport-offer from {from}"));
                        continue;
                    }
                    if data["probe"].as_bool() == Some(true) {
                        conn.answer_upgrade_probe(&from).await;
                    }
                    // A dial on the meeting place of a device forgotten here: it
                    // can never be matched, so refuse it now, by name.
                    //
                    // The answer is owed REGARDLESS of the link we still hold
                    // for that peer: a stale link used to suppress it, so the
                    // peer waited out its whole window for an answer that was
                    // already true. Only a live direct pending suppresses it:
                    // that means we are dialing this peer right now, on the same
                    // credential, so the offer is part of our own race.
                    if refuse_forgotten_dial(
                        conn.direct_pending.contains_key(&from),
                        conn.links.contains_key(&from),
                        data["ch"].as_str().is_some_and(|c| {
                            forgotten_channels.contains(c)
                                || revoked_secrets.iter().any(|s| host.channel_of(s) == c)
                        }),
                    ) {
                        refuse_unrecognized_dial(&sio, &from, log.as_ref()).await;
                        continue;
                    }
                    // Bug 2: the sender re-dialed after mid-transfer death.
                    // If we don't have a DirectPending, buffer the offer and
                    // replay it once start_direct creates one (same pattern as
                    // Bug 1's pre-PAKE buffer). Without this, on_transport_offer
                    // finds no pending and silently drops the offer.
                    if conn.direct_pending.contains_key(&from) {
                        conn.on_transport_offer(
                            &from,
                            cands,
                            srflx,
                            peer_server_public,
                            peer_proto,
                        );
                    } else {
                        // Also try to re-arm direct proactively: if we still
                        // know this peer's (name,secret), create the pending
                        // now so the buffered offer is replayed immediately.
                        let known = host.devices_load().into_iter().find(|(n, _)| {
                            conn.links.get(&from).map(|l| l.name == *n).unwrap_or(false)
                        });
                        // The re-arm below can take this peer's arm slot and
                        // still start nothing: `start_direct` declines a peer it
                        // already holds a live transport to. A one-shot fleet
                        // dialer that this device knows by a paired name (the
                        // owner, for a device it enrolled) has exactly that, a
                        // WebRTC link, so the answer just below then read the
                        // slot as taken and the dialer waited out its candidate
                        // bound. An arm that armed nothing does not spend it.
                        let mut rearm_armed_nothing = false;
                        if let Some((name, secret)) = known {
                            // Bounded like the fleet arms: this offer site
                            // fires on every transport-offer the peer sends.
                            let now = Instant::now();
                            if fleet_arm_allowed(
                                fleet_arm_at.get(&from).copied(),
                                now,
                                FLEET_ARM_COOLDOWN,
                            ) {
                                fleet_arm_at.insert(from.clone(), now);
                                conn.start_direct(&from, &name, &secret).await;
                                rearm_armed_nothing = !conn.direct_pending.contains_key(&from);
                            } else {
                                log.debug(&format!(
                                    "fleet: re-arm for {from} skipped, armed recently"
                                ));
                            }
                        }
                        // A one-shot dialer on our FLEET channel (`tunlion
                        // shell/exec/reach <sibling>` from a device with no daemon
                        // broker, e.g. Windows). Daemons pick ONE dialer by sid
                        // (the fleet adoption arm), so when our sid is the higher
                        // one we never armed a pending for it and its offer sat
                        // here forever: it then had only a WebRTC link, which
                        // cannot carry the certificate proof, and reported "can't
                        // reach". A one-shot never dials on presence, only answers
                        // offers, so answering it cannot glare. Its offer is the
                        // one without `ch` (every daemon offer names its meeting
                        // place, conn.rs start_direct_inner). The link it gets is
                        // fleet-pending and authorizes nothing until fleet-hello
                        // verifies, exactly like a daemon's.
                        if !conn.direct_pending.contains_key(&from)
                            && fleet_pending.contains(&from)
                            && data["ch"].is_null()
                        {
                            if let Some(rv) = ports.identity.fleet_rv() {
                                // Bounded like the other arms, and it must not
                                // take over a live pair link.
                                let now = Instant::now();
                                if fleet_arm_blocked_by_pair_link(&conn, &from, &host.devices_load()) {
                                    log.debug(&format!(
                                        "fleet: answer for {from} skipped, it is a live pair link"
                                    ));
                                } else if rearm_armed_nothing
                                    || fleet_arm_allowed(
                                        fleet_arm_at.get(&from).copied(),
                                        now,
                                        FLEET_ARM_COOLDOWN,
                                    )
                                {
                                    fleet_arm_at.insert(from.clone(), now);
                                    log.debug(&format!(
                                        "fleet: answering a one-shot dialer's transport-offer from {from}"
                                    ));
                                    conn.start_direct_fleet(&from, &rv).await;
                                } else {
                                    log.debug(&format!(
                                        "fleet: answer for {from} skipped, armed recently"
                                    ));
                                }
                            }
                        }
                        // A daemon sibling re-dialing on our FLEET channel while
                        // we already hold a link to it (the WebRTC fallback).
                        // Neither branch above matches it (its offer names the
                        // fleet channel and the link carries no pair secret), so
                        // its offers were buffered forever and the direct path
                        // never armed. Arm exactly one fleet pending for this
                        // offer when the link is fleet-shaped; the offer is fed
                        // into it just below. A repeat offer then finds the
                        // pending and feeds it instead of arming another.
                        if !conn.direct_pending.contains_key(&from) && cfg!(feature = "fleet") {
                            if let Some(rv) = ports.identity.fleet_rv() {
                                let fleet_ch = host.channel_of(&rv);
                                // `fleet_pending` is the evidence: this peer was
                                // seen on the fleet channel, which is derived
                                // from the fleet secret, so the offer below can
                                // only be the fleet relationship. Arming the
                                // direct grants nothing: the link stays
                                // fleet-pending until the certificate hello
                                // verifies, and that is where a revoked peer is
                                // refused.
                                let action = linked_fleet_offer_action(
                                    conn.links.contains_key(&from),
                                    conn.direct_pending.contains_key(&from),
                                    data["ch"].as_str(),
                                    Some(fleet_ch.as_str()),
                                    crate::recv::fleet::shaped_link(&conn, &from, Some(rv.as_str())),
                                    fleet_pending.contains(&from),
                                    conn.my_id.as_str(),
                                    from.as_str(),
                                );
                                if matches!(
                                    action,
                                    LinkedFleetOffer::ArmDial | LinkedFleetOffer::ArmAnswer
                                ) {
                                    // Bounded: one arm per peer per window. The
                                    // sibling re-offers every ~1.2 s, and each
                                    // arm starts a direct attempt that can be
                                    // retired into the bounded retirement
                                    // drain, which then refuses EVERY direct
                                    // attempt for the whole session. A live
                                    // pair link is left alone: the fleet
                                    // relationship must not replace it.
                                    let now = Instant::now();
                                    if fleet_arm_blocked_by_pair_link(&conn, &from, &host.devices_load()) {
                                        log.debug(&format!(
                                            "fleet: arm for {from} skipped, it is a live pair link"
                                        ));
                                    } else if fleet_arm_allowed(
                                        fleet_arm_at.get(&from).copied(),
                                        now,
                                        FLEET_ARM_COOLDOWN,
                                    ) {
                                        fleet_arm_at.insert(from.clone(), now);
                                        log.debug(&format!(
                                            "fleet: arming direct for linked sibling {from}'s transport-offer ({})",
                                            if action == LinkedFleetOffer::ArmDial {
                                                "dialer"
                                            } else {
                                                "answer"
                                            }
                                        ));
                                        conn.start_direct_fleet(&from, &rv).await;
                                    } else {
                                        log.debug(&format!(
                                            "fleet: arm for {from} skipped, armed recently"
                                        ));
                                    }
                                }
                            }
                        }
                        if conn.direct_pending.contains_key(&from) {
                            // Re-arm succeeded — process the offer now.
                            conn.on_transport_offer(
                                &from,
                                cands,
                                srflx,
                                peer_server_public,
                                peer_proto,
                            );
                        } else {
                            conn.buffer_offer(
                                &from,
                                (
                                    cands,
                                    srflx,
                                    peer_server_public,
                                    peer_proto,
                                    data["ch"].as_str().map(String::from),
                                ),
                            );
                            log.debug(&format!(
                                "buffering re-dial transport-offer from {from} (no pending yet)"
                            ));
                        }
                    }
                    continue;
                }
                // L1-a: PAKE messages ride the opaque `signal` relay. Route them
                // into THAT `from` peer's own ephemeral ceremony (recv code path).
                // On confirm the secret is agreed; that peer becomes the
                // authenticated sender and we DISCARD the secret. A failed/aborted
                // ceremony drops ONLY that candidate (a decoy / wrong-words peer),
                // it never bails the receive: the real sender's ceremony is
                // independent and still live.
                if recv_code_path
                    && matches!(
                        data["type"].as_str(),
                        Some("pake-msg") | Some("pake-confirm")
                    )
                {
                    // Already authenticated a sender? Ignore stray PAKE traffic
                    // from anyone else, including a late decoy. The sender itself
                    // re-sends its confirmation until it hears ours, so a copy
                    // from it means ours was lost: answer it, change nothing.
                    if recv_pake_done {
                        let fps = match conn.link(&from) {
                            Some(l) => match &l.peer {
                                Some(p) => p.fingerprints().await,
                                None => None,
                            },
                            None => None,
                        };
                        let fp_ref = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                        if let Some(cer) = st.recv_cers.get_mut(&from) {
                            if let PakeInbound::Reply(reply) = cer.on_signal(&data, fp_ref) {
                                sio.emit("signal", json!({ "to": from, "data": reply }))
                                    .await
                                    .ok();
                            }
                        }
                        continue;
                    }
                    // A sender of ANOTHER code on the same device shares this
                    // room and may run its ceremony at us. It names its own
                    // nameplate: not ours to run, and not a reason to fail.
                    // Any PAKE traffic still proves that peer is a current build.
                    recv_pake_heard = true;
                    let ours_np = recv_pake_template
                        .as_ref()
                        .map(|(_, np)| np.as_str())
                        .unwrap_or("");
                    if crate::recv::ceremony::addressed_to(&data, ours_np) == Some(false) {
                        st.recv_cers.remove(&from);
                        st.recv_deadlines.remove(&from);
                        st.recv_pending_offers.remove(&from);
                        recv_pending_direct.remove(&from);
                        log.debug(&format!(
                            "recv: {from} runs another code's ceremony; not our sender"
                        ));
                        continue;
                    }
                    // Mint this peer's ceremony on first sight (bounded), or route
                    // into its existing one. If the peer was already dropped (budget
                    // expired) or we are at the candidate cap, ignore its traffic.
                    if !st.recv_cers.contains_key(&from) {
                        if st.recv_cers.len() >= RECV_MAX_CANDIDATES {
                            log.debug("recv: candidate cap reached, ignoring extra peer's PAKE");
                            continue;
                        }
                        if let Some((pw, np)) = &recv_pake_template {
                            st.recv_cers.insert(
                                from.clone(),
                                Ceremony::new(
                                    pw,
                                    np,
                                    crate::recv::ceremony::pair_v2_caps(),
                                    filament_id::IntroScope::Device.to_byte(),
                                ),
                            );
                            st.recv_deadlines
                                .entry(from.clone())
                                .or_insert_with(|| Instant::now() + recv_pake_budget);
                            recv_pake_overall_deadline
                                .get_or_insert_with(|| Instant::now() + recv_pake_budget);
                        }
                    }
                    let fps = match conn.link(&from) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    let fp_ref = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                    // Extract secret first to avoid borrow checker issues with clear() and start_direct
                    let mut secret_opt: Option<String> = None;
                    let mut is_abort = false;
                    let mut abort_why = String::new();
                    let mut peer_direct = false;
                    let mut peer_handoff = false;
                    if let Some(cer) = st.recv_cers.get_mut(&from) {
                        match cer.on_signal(&data, fp_ref) {
                            PakeInbound::Consumed => {
                                secret_opt = cer.secret().cloned();
                                peer_direct = cer.peer_supports_direct();
                                peer_handoff = cer.peer_supports_handoff();
                            }
                            PakeInbound::Abort(why) => {
                                is_abort = true;
                                abort_why = why;
                            }
                            PakeInbound::Ignored => {}
                            PakeInbound::Reply(reply) => {
                                sio.emit("signal", json!({ "to": from, "data": reply }))
                                    .await
                                    .ok();
                            }
                        }
                    }
                    if let Some(sec) = secret_opt {
                        // This peer authenticated. Record it as THE sender, and
                        // keep only its ceremony: it answers the sender's re-sent
                        // confirmation should ours have been lost.
                        recv_pake_done = true;
                        st.recv_cers.retain(|pid, _| pid == &from);
                        st.recv_deadlines.clear();
                        // The confirmed session: this exact sid and the DTLS
                        // fingerprint pair the confirmation MAC bound. Every
                        // code-receive decision is checked against it.
                        let confirmed_fps = st
                            .recv_cers
                            .get(&from)
                            .and_then(|c| c.confirmed_fingerprints())
                            .map(|(mine, theirs)| (mine.to_string(), theirs.to_string()));
                        // The progression block stops once a sender is settled, and
                        // its confirmation can verify here before ours went out.
                        if let Some((my_fp, their_fp)) = fp_ref {
                            let ours = st
                                .recv_cers
                                .get_mut(&from)
                                .and_then(|c| c.take_confirm_payload(my_fp, their_fp));
                            if let Some(data) = ours {
                                sio.emit("signal", json!({ "to": from, "data": data }))
                                    .await
                                    .ok();
                            }
                        }
                        log.say(&log.paint(Tone::Dim, "  authenticated, receiving"));
                        // Make-before-break: race direct QUIC beside the WebRTC
                        // link, which keeps receiving; the sender leads the
                        // move to QUIC at a frame boundary if it wins. A
                        // browser sender cannot take direct QUIC at all.
                        let promo = if peer_direct {
                            conn.start_direct_promote(
                                &from,
                                &from,
                                &sec,
                                crate::conn::PromoteRole::Follow,
                                peer_handoff,
                            )
                            .await
                        } else {
                            crate::conn::Promotion::Retained
                        };
                        conn.bind_active(&from);
                        match &confirmed_fps {
                            Some((mine, theirs)) => {
                                conn.bind_code_session(&from, (mine.as_str(), theirs.as_str()), &sec)
                            }
                            None => log.debug(
                                "recv: confirmed ceremony carries no fingerprint pair; no code authority",
                            ),
                        }
                        // A retained link is unannounced here too, and this loop's
                        // ChannelReady arm sends `caps` and the signed L3 announce,
                        // which a peer on a retained link would otherwise never get.
                        conn.rearm_channel_ready(&from, promo);
                        // #161 (WebRTC/relay path): issue the possession challenge
                        // now that this peer authenticated. The transfer starts on
                        // the retained WebRTC link, which has no pair-proof for a
                        // fresh code peer (no stored secret) and no DirectReady, so
                        // without this its identity never resolves and revocation
                        // cannot bind. If the promotion later hands over to direct,
                        // DirectReady resolves it again on the new link; the helper
                        // is idempotent with that site.
                        if recv_code_path {
                            if let Some(l) = conn.link_mut(&from) {
                                crate::identity::resolve_peer_identity(l);
                            }
                            let (idev_known, proven) = conn
                                .link(&from)
                                .map(|l| {
                                    (
                                        l.identity_device_pub.is_some(),
                                        l.identity_binding == cap::BindingStrength::Proven,
                                    )
                                })
                                .unwrap_or((false, false));
                            if !proven && !idev_known {
                                if let Some(t) = conn.transport_of(&from) {
                                    ports
                                        .identity
                                        .issue_proven_challenge_and_hold(
                                            &conn,
                                            &from,
                                            &t,
                                            &st.pending_proven,
                                            &mut identity_nonces,
                                        )
                                        .await;
                                }
                            }
                        }
                        // Replay any buffered transport-offer that arrived before PAKE
                        // (now that start_direct created a DirectPending with the secret)
                        if let Some((cands, srflx, server_public, proto)) =
                            recv_pending_direct.remove(&from)
                        {
                            conn.on_transport_offer(&from, cands, srflx, server_public, proto);
                        }
                        recv_pending_direct.clear();
                        // Replay any buffered file offers from this peer
                        let buffered = st.recv_pending_offers.remove(&from);
                        st.recv_pending_offers.clear();
                        if let Some(offer) = buffered {
                            let _ = tx.send(offer.into_event(&from));
                        }
                        continue;
                    }
                    if is_abort {
                        st.recv_cers.remove(&from);
                        st.recv_deadlines.remove(&from);
                        st.recv_pending_offers.remove(&from);
                        recv_pending_direct.remove(&from);
                        log.debug(&format!(
                            "recv: candidate {from} refused ({abort_why}), dropped"
                        ));
                    }
                    continue;
                }
                // C18: an offer from an unlinked roster peer creates a polite
                // responder link (browsers mesh-dial everyone, fix #7 rules).
                // A responder that could not be built (or a peer announcing a
                // malformed uid) gets no signal applied; the daemon carries on.
                let r = conn.ensure_responder(&from, &data).await;
                if peer_step(daemon, &from, "responder", r, log.as_ref())?.is_none() {
                    continue;
                }
                // Stage into a pending build, hold during a pending direct
                // attempt (the offer is sent once per connection), else apply.
                conn.deliver_sdp_signal(&v).await;
            }
            // rung-1: authenticated direct-QUIC won the race, adopt as a
            // pre-trusted Link, then funnel into the normal ChannelReady handler.
            Ev::Lan(e) => match e {
                filament_transport::lan::LanEvent::Found { name, addr } => {
                    if filament_transport::lan::may_dial(signaling_down_since.is_some(), lan_started.elapsed()) && !conn.has_link_to(&name) {
                        let devices = host.devices_load();
                        if let Some((n, sec)) = devices.iter().find(|(n, _)| n.eq_ignore_ascii_case(&name)).cloned() {
                            let own = lan_ownership(&ports, l3.as_ref(), &devices).await;
                            conn.lan_dial(&n, &sec, false, &[addr], &own);
                        }
                    }
                }
                e @ filament_transport::lan::LanEvent::Linked { .. } => {
                    crate::lan_glue::on_linked(conn, &tx, e, log.as_ref());
                }
                // Phase 2 (pairing nearby) consumes this.
                filament_transport::lan::LanEvent::PairingNearby { .. } => {}
            },
            Ev::DirectReady(pid, t, route) => {
                let named_before = conn.link(&pid).and_then(|l| l.verified_name.clone());
                let verdict = conn.adopt_direct(&pid, t.clone(), route);
                let tkey = match verdict {
                    crate::conn::DirectAdoption::Adopted { tkey, .. } => tkey,
                    _ => continue,
                };
                // A direct link to a REMEMBERED device was authenticated by its
                // pair secret (the QUIC keying-material MAC), the proof a
                // WebRTC link gets from `pair-proof`. Only the pair-proof path
                // ever said so, so a daemon receiving from a known device over
                // QUIC (the usual case) never confirmed whose identity it had
                // verified. Said once, when the link first gains the name.
                if named_before.is_none() {
                    if let Some(n) = conn.link(&pid).and_then(|l| l.verified_name.clone()) {
                        if host.devices_load().iter().any(|(d, _)| *d == n) {
                            log.say(&format!("identity verified: '{n}' (auto-accepting)"));
                        }
                    }
                }
                if let Some(k) = tkey.filter(|_| route != filament_transport::lan::ROUTE_LAN) {
                    conn.spawn_direct_workers(&pid, &t, k);
                }
                // A link on a brokered meeting place: adoption just copied the
                // dial name into verified_name and marked it trusted. Re-bind it
                // to the broker's proven identity, on every (re)adoption.
                if let Some(by) = brokered_pids.get(&pid) {
                    if let Some(l) = conn.link_mut(&pid) {
                        crate::recv::revocation::bind_brokered_link(l, by);
                    }
                }
                // #30: Send nonce challenge at link adoption so Proven settles
                // before any gated open. Under authoritative, HOLD ChannelReady
                // until the possession-sig round-trip completes or 3s timeout,
                // so short-session gates never decide on Inferred while a
                // challenge is in flight.
                // Resolve identity from the stored cert first so device_pub is
                // populated at adopt time; otherwise needs_proven is always false
                // and the possession-sig challenge never fires.
                if let Some(l) = conn.link_mut(&pid) {
                    crate::identity::resolve_peer_identity(l);
                }
                let (idev_known, proven) = conn
                    .link(&pid)
                    .map(|l| {
                        (
                            l.identity_device_pub.is_some(),
                            l.identity_binding == cap::BindingStrength::Proven,
                        )
                    })
                    .unwrap_or((false, false));
                // #161: in shadow mode, a typed-code link with NO identity still
                // needs the challenge so revocation can bind: shadow mode never
                // resolves a fresh code peer's identity otherwise (the old code
                // issued the challenge under authoritative only), and the gate
                // would then decide a legacy-trusted offer with
                // cert_revoked_for(None)=false, letting a revoked device push a
                // transfer before its revoked cert resolves.
                let consent_identity = consented_identity_peer(
                    &conn,
                    &pid,
                    recv_code_path,
                    recv_pake_done,
                    yes,
                    daemon,
                ).await;
                let needs_challenge = if host.cap_authoritative() {
                    (idev_known && !proven) || (!idev_known && consent_identity)
                } else {
                    consent_identity && !idev_known
                };
                if needs_challenge {
                    // Shared issue-and-hold (hold-then-await; see the helper). This
                    // registers the pending_proven hold BEFORE sending, identically to
                    // the ChannelReady site, so the two sites cannot diverge on order.
                    ports
                        .identity
                        .issue_proven_challenge_and_hold(
                            &conn,
                            &pid,
                            &t,
                            &st.pending_proven,
                            &mut identity_nonces,
                        )
                        .await;
                    if host.cap_authoritative() {
                        log.say(&format!(
                            "  identity challenge sent to {pid}, holding until Proven or timeout"
                        ));
                        // DirectReady-specific release policy: HOLD ChannelReady (do not
                        // emit it here) and RE-EMIT it when the 3s hold expires, so a
                        // direct link's gates never observe Inferred at all.
                        let hold_t = t.clone();
                        let hold_tx = tx.clone();
                        let hold_pending = st.pending_proven.clone();
                        let hold_pid = pid.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(PROVEN_CHALLENGE_DEADLINE).await;
                            if hold_pending.lock().unwrap().contains_key(&hold_pid) {
                                hold_pending.lock().unwrap().remove(&hold_pid);
                                let _ = hold_tx.send(Ev::sourced_channel_ready(hold_pid, hold_t));
                            }
                        });
                    } else {
                        // #161 shadow mode: the typed-code path already rearmed
                        // ChannelReady at PAKE confirm. Issue the challenge for
                        // identity but do NOT hold the channel; the file-offer
                        // hold re-injects the first offer until identity settles.
                        let _ = tx.send(Ev::sourced_channel_ready(pid, t));
                    }
                } else {
                    // Keep the transport's own source on the re-emit. An
                    // unsourced ChannelReady hides which transport it belongs
                    // to, so a replacement cannot retire the previous
                    // transport's fleet nonces.
                    let _ = tx.send(Ev::sourced_channel_ready(pid, t));
                }
            }
            Ev::DirectWorkersReady(pid, workers, primary_source) => {
                if conn.accept_workers_ready(&pid, workers, primary_source) {
                    let count = conn.link(&pid).map(|l| l.workers.len()).unwrap_or(0);
                    log.debug(&format!("worker transports ready: {pid} {count} workers"));
                } else {
                    log.debug(&format!("stale worker transports refused: {pid}"));
                }
            }
            // P5 (GAP-6): relay->direct upgrade standby connected (receiver side).
            // Stash + VERIFY rather than adopt, see the send-loop twin.
            Ev::DirectUpgradeReady(pid, t, route) => {
                conn.stash_upgrade_standby(&pid, t, route);
            }
            Ev::ChannelReady(pid, t) => {
                // Continuation is bound to the code-authorized link.
                if recv_code_path
                    && recv_pake_done
                    && conn.code_session.as_ref().is_some_and(|s| s.sid() == pid.as_str())
                {
                    admit_code_stream_event(
                        &conn,
                        &mut code_authority_cache,
                        recv_code_path,
                        recv_pake_done,
                        &pid,
                        &mut st.by_sid,
                        log.as_ref(),
                        CodeStreamEvent::Ready,
                    )
                    .await?;
                }
                // #39 (fleet-trust): the WebRTC/relay path's possession challenge is
                // NOT issued here. At ChannelReady on the WebRTC path, verified_name is
                // not set yet (the pair-proof round-trip sets it AFTER the channel opens),
                // so resolve_peer_identity finds no identity, needs_proven is false, and
                // the challenge would be skipped — the live rig caught exactly this. The
                // challenge for the WebRTC/relay path is issued from the pair-proof
                // handler, where verified_name is set and identity first RESOLVES on that
                // path; the DirectReady path issues at adoption (identity already resolved
                // by then). Both go through the now-idempotent issue_proven_challenge_and_hold,
                // which dedupes by a live pending_proven entry so the two sites are
                // order-independent and cannot clobber each other's nonce.
                //
                // #161 EXCEPTION (typed-code path): a fresh code peer has NO stored pair
                // secret, so pair-proof never fires and the #39 rule above would leave its
                // identity permanently unresolved on the WebRTC transport - the direct
                // path resolves it at DirectReady, the WebRTC path would never. Without
                // the challenge its cert never reaches the gate, so revocation cannot
                // bind and a revoked device's first transfer lands. The challenge is
                // issued at PAKE confirm (the peer is authenticated and its responder
                // loop is live), not here: at ChannelReady the sender is not yet ready
                // to answer, and the 3s hold would expire before it is.
                // #161 EXCEPTION (typed-code path, transport-up re-issue): a
                // fresh code peer has NO stored pair secret, so pair-proof never
                // fires and the #39 rule above would leave its identity
                // permanently unresolved on the WebRTC transport. The direct
                // path resolves it at DirectReady; the WebRTC path issues the
                // challenge at PAKE confirm. When that PAKE-confirm challenge
                // was LOST because the WebRTC transport was not yet up (the
                // direct-blocked fallback establishes the data channel AFTER
                // PAKE), this ChannelReady re-issue delivers it now that the
                // transport is genuinely ready. Gated on recv_pake_done so the
                // normal WebRTC path (ChannelReady BEFORE PAKE) never gets an
                // early challenge the sender cannot answer - only the case
                // where the channel arrived after the ceremony.
                let consent_identity = consented_identity_peer(
                    &conn,
                    &pid,
                    recv_code_path,
                    recv_pake_done,
                    yes,
                    daemon,
                ).await;
                if consent_identity {
                    if let Some(l) = conn.link_mut(&pid) {
                        crate::identity::resolve_peer_identity(l);
                    }
                    let (idev_known, proven) = conn
                        .link(&pid)
                        .map(|l| {
                            (
                                l.identity_device_pub.is_some(),
                                l.identity_binding
                                    == filament_cap::capability::BindingStrength::Proven,
                            )
                        })
                        .unwrap_or((false, false));
                    if !proven && !idev_known {
                        ports
                            .identity
                            .issue_proven_challenge_and_hold(
                                &conn,
                                &pid,
                                &t,
                                &st.pending_proven,
                                &mut identity_nonces,
                            )
                            .await;
                    }
                }
                // web-shell discovery: tell the peer whether this receiver offers a
                // terminal (l2_enabled = `up --shell` / TUNLION_L2). The browser
                // shows its per-device shell button ONLY when this is true; the
                // actual pty-open is still gated server-side by the cap/policy.
                let _ = t
                    .send_control(&json!({ "type": "caps", "shell": l2_enabled }))
                    .await;
                // Local discovery: every time a paired device links, by any
                // route, tell it every address we have, so it can find us later
                // with no server (spec section 8). Only to a proven identity.
                if let (Some(svc), true) = (conn.lan.as_ref(), conn.link(&pid).is_some_and(|l| l.trusted && l.verified_name.is_some())) {
                    let _ = t.send_control(&svc.hello_json()).await;
                }
                // L3 (serve_tun mesh): on a datagram-capable (direct) link, send a
                // SIGNED announce of our overlay address, bound to THIS link's
                // channel binding so it can't be replayed elsewhere. Both ends
                // announce on their own ChannelReady, so each learns the other.
                // Also replay any announce that arrived BEFORE this transport was
                // installed (fix #3), now that the link can carry datagrams.
                // Fleet auto-mesh: this link came off the fleet channel, so there
                // is no pair secret to prove. Present the owner-signed certificate
                // bound to THIS link instead.
                // Send link control on the transport actually installed for this
                // link, not on the one a possibly superseded ChannelReady event
                // carried. With two transports racing for one peer id, the loser
                // can deliver this event while the winner is installed; signing
                // and sending our fleet hello down the loser made the peer never
                // receive it, while we accepted the peer's hello. That showed up
                // as a link that stays fleet-unverified on one side only.
                let t = conn.transport_of(&pid).unwrap_or(t);
                // A challenge belongs to the INSTALLED transport: its epoch is
                // the link's (generation, source), not the source of this event
                // (recv/fleet_bind.rs). A re-established transport can reuse the
                // same peer id (warm re-dial after a zombie drop); on that
                // rotation our nonce is retired (verify-only, short TTL, never
                // signed with), a fresh one is minted, and the peer's nonce is
                // dropped because it was chosen for the previous transport. An
                // event delivered by a transport that is NOT installed (a racing
                // loser) changes nothing.
                let installed = conn.link(&pid).map(|l| fleet_bind::Epoch {
                    generation: l.generation,
                    source: l.source,
                });
                let held_epoch = bind_epoch.get(&pid).copied();
                if fleet_bind::epoch_change(held_epoch, installed) == fleet_bind::EpochChange::Rotated {
                    let now = Instant::now();
                    // The binding moved: what the OLD binding proved is stale.
                    // A fleet sibling verified on it must verify again on the
                    // new one, or it stays a non-sibling forever.
                    if let Some(e) = installed {
                        fleet_standing_after_rotation(
                            &mut fleet_standing,
                            &mut fleet_verified,
                            &mut fleet_pending,
                            &pid,
                            e,
                        );
                    }
                    let cleared_ours = match bind_ours.remove(&pid) {
                        Some(old) => {
                            bind_retired.entry(pid.clone()).or_default().retire(old, now);
                            true
                        }
                        None => false,
                    };
                    let cleared_theirs = bind_theirs.remove(&pid).is_some();
                    bind_challenge.remove(&pid);
                    if ports.identity.fleet_rv().is_some() {
                        fleet_step(
                            log.as_ref(),
                            daemon,
                            fleet_trace.as_deref(),
                            &conn,
                            &pid,
                            "rechallenged",
                            &format!(
                                "epoch-rotated retired_ours={cleared_ours} cleared_theirs={cleared_theirs}"
                            ),
                            "none",
                            "none",
                        );
                        let n = bind_resets.entry(pid.clone()).or_insert(0);
                        *n = n.saturating_add(1);
                        fleet_hello_note(
                            log.as_ref(),
                            fleet_trace.as_deref(),
                            &format!(
                                "fhello-bind pid={pid} event=epoch-rotated from={held_epoch:?} to={installed:?} event_source={event_source:?} retired_ours={cleared_ours} cleared_theirs={cleared_theirs} resets={n}"
                            ),
                        );
                    }
                }
                if let Some(e) = installed {
                    bind_epoch.insert(pid.clone(), e);
                    bind_source.insert(pid.clone(), e.source);
                }
                // No exporter on this transport: open the challenge. Our nonce
                // goes out now; anything we SEND waits until theirs arrives.
                if t.channel_binding().is_none() {
                    // Generate ONCE per link, not per ChannelReady. This fires
                    // again on every re-establish and re-announce, and a fresh
                    // nonce here would invalidate the one the peer is already
                    // signing against, which shows up as a permanent
                    // "signature or channel-binding mismatch". The nonce is
                    // dropped with the link, so a genuinely new link still gets a
                    // new one. Re-send the stored value every time, so a peer
                    // that missed the first copy still gets it.
                    let minted = !bind_ours.contains_key(&pid);
                    let nonce = bind_ours
                        .entry(pid.clone())
                        .or_insert_with(link_nonce)
                        .clone();
                    if let Some(e) = installed {
                        let now = Instant::now();
                        bind_challenge
                            .entry(pid.clone())
                            .and_modify(|c| c.note_sent(now))
                            .or_insert_with(|| fleet_bind::Challenge::new(e, nonce.clone(), now));
                    }
                    let sent = t
                        .send_control(&json!({
                            "type": "l3-nonce",
                            "nonce": base64::engine::general_purpose::STANDARD.encode(&nonce),
                        }))
                        .await
                        .is_ok();
                    if ports.identity.fleet_rv().is_some() {
                        let prefix = nonce_prefix(&nonce);
                        if minted {
                            fleet_step(
                                log.as_ref(),
                                daemon,
                                fleet_trace.as_deref(),
                                &conn,
                                &pid,
                                "minted",
                                &format!("channel-ready nonce={prefix}"),
                                "dtls",
                                "none",
                            );
                        }
                        fleet_step(
                            log.as_ref(),
                            daemon,
                            fleet_trace.as_deref(),
                            &conn,
                            &pid,
                            "sent-nonce",
                            &format!(
                                "{} nonce={prefix}",
                                if sent { "channel-ready" } else { "send-failed" }
                            ),
                            "dtls",
                            "none",
                        );
                    }
                }
                // Only for a node that is actually IN a fleet: this fires on every
                // ChannelReady, and a user with no fleet has nothing to diagnose
                // here. It is what made the dial-glare visible, so it stays.
                if ports.identity.fleet_rv().is_some() {
                    log.debug(&format!(
                        "fleet-hello decision pid={pid}: rv={} pending={} shaped={} verified={} cb={} secret={:?}",
                        ports.identity.fleet_rv().is_some(),
                        fleet_pending.contains(&pid),
                        crate::recv::fleet::shaped_link(&conn, &pid, ports.identity.fleet_rv().as_deref()),
                        fleet_verified.contains(&pid),
                        t.channel_binding().is_some(),
                        conn.link(&pid)
                            .and_then(|l| l.expected_secret.as_ref().map(|(n, _)| n.clone())),
                    ));
                }
                // H1: a DataChannel's binding folds in its DTLS fingerprints.
                let link_fps = link_fingerprints(&conn, &pid).await;
                // Also when the peer is verified but we have not greeted it on
                // THIS binding: its hello for the new binding can be verified
                // before our rotation is processed, and the peer needs ours.
                if cfg!(feature = "fleet")
                    && (!fleet_verified.contains(&pid) || fleet_standing.hello_owed(&pid, installed))
                    && ports.identity.fleet_rv().is_some()
                    && (fleet_pending.contains(&pid)
                        || crate::recv::fleet::shaped_link(
                            &conn,
                            &pid,
                            ports.identity.fleet_rv().as_deref(),
                        ))
                {
                    // Mark it, so the L3 gate and the drop-cleanup track this link
                    // even when it arrived via warm-hold rather than presence.
                    if cfg!(feature = "fleet") {
                        fleet_pending.insert(pid.clone());
                    }
                    if let Some(sign_cb) = signing_binding(&t, &pid, &bind_theirs, link_fps.as_ref()) {
                        match ports
                            .identity
                            .make_fleet_hello(&sign_cb, &ports.env.display_name)
                        {
                            Ok(hello) => {
                                let sent = t.send_control(&hello).await.is_ok();
                                // Stamped only once it went out, so a failed
                                // send stays owed and the next ChannelReady
                                // retries it.
                                if let (true, Some(e)) = (sent, installed) {
                                    fleet_standing.greeted(&pid, e);
                                }
                                fleet_step(
                                    log.as_ref(),
                                    daemon,
                                    fleet_trace.as_deref(),
                                    &conn,
                                    &pid,
                                    "sent-hello",
                                    if sent { "channel-ready" } else { "send-failed" },
                                    cb_kind(&t),
                                    "none",
                                );
                            }
                            Err(e) => log.debug(&format!("fleet-hello not sent to {pid}: {e}")),
                        }
                    }
                }
                #[cfg(feature = "mesh")]
                if let Some(l3) = l3.as_ref() {
                    if let Some(sign_cb) = signing_binding(&t, &pid, &bind_theirs, link_fps.as_ref()) {
                        if let Some(ann) = l3.make_announce(&sign_cb) {
                            let _ = t.send_control(&ann.to_json()).await;
                        }
                    }
                    if let Some(cb) = in_binding(&t, &pid, &bind_ours, link_fps.as_ref()) {
                        if let Some(pending) = l3_seen.get(&pid) {
                            if let Ok(ip) = pending.verify(&cb) {
                                // Seq check AFTER verify, never before, so an
                                // unauthenticated message cannot poison the
                                // last-seen map. verify() proves the key, the
                                // channel binding and possession; none of those
                                // stop a genuine announce being replayed onto
                                // the SAME channel later.
                                if fleet_bind::is_own_device(&pending.pubkey, host.overlay_pubkey().ok()) {
                                    // Our own overlay key, from a peer: never a
                                    // route to install.
                                    log.debug(&format!(
                                        "  l3-announce from {pid} ignored: {}",
                                        fleet_bind::OWN_DEVICE_KEY
                                    ));
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        "ignored",
                                        concat!("announce-", "own-device-key"),
                                        "none",
                                        "none",
                                    );
                                } else if !crate::recv::fleet::route_ok(
                                    &conn,
                                    &pid,
                                    pending.relay_datagrams,
                                ) {
                                    log.debug(&format!(
                                        "  l3-announce from {pid} ignored: relayed link and peer does not advertise relay datagrams"
                                    ));
                                } else if overlay_key_refused(
                                    &ports,
                                    host.as_ref(),
                                    &pending.pubkey,
                                ) {
                                    // The overlay key IS the device key: a
                                    // revoked or forgotten device gets no route.
                                    log.debug(&format!(
                                        "  l3-announce from {pid} ignored: its key is revoked here"
                                    ));
                                } else if l3.accept_seq(&pending.pubkey, pending.seq).await {
                                    let who =
                                        conn.link(&pid).map(|l| l.shown()).unwrap_or_default();
                                    let v4 = pending.addr_v4();
                                    l3.add_peer(&pid, &who, ip.into(), Some(v4.into()), t.clone())
                                        .await;
                                    // Store overlay addresses for `tunlion addr <device>`
                                    let store = ports.store.clone();
                                    let who_owned = who.to_string();
                                    tokio::spawn(async move {
                                        let _ = crate::sim_rt::run_blocking(move || {
                                            store.devices_touch(&who_owned, Some(ip), Some(v4));
                                        })
                                        .await;
                                    });
                                } else {
                                    log.debug(&format!(
                                        "  l3-announce from {pid} ignored: stale sequence {}",
                                        pending.seq
                                    ));
                                }
                            }
                        }
                    }
                }
                // Name the peer once, and only by a name. A second link to the
                // same sender (a candidate or a re-dial) announced itself again,
                // and a link not yet named by proof announced its raw signaling
                // id: the lab read "ok w1-a" then "ok DrUEPIADYWGghg6rAAVO".
                let announce = conn.link(&pid).and_then(|l| {
                    let label = l.label().to_string();
                    let raw = crate::conn::label_is_raw_id(&label, &pid, l.uid.as_deref())
                        || conn.links.keys().any(|k| k == &label);
                    let dup = conn.links.iter().any(|(k, o)| {
                        k != &pid && o.presence == Presence::Ready && o.label() == label
                    });
                    if (raw && !log.enabled(Level::Debug)) || dup {
                        log.debug(&format!("link ready: {label} (pid {pid}), not announced"));
                        None
                    } else {
                        Some(label)
                    }
                });
                if let Some(l) = conn.link_mut(&pid) {
                    if let Some(label) = &announce {
                        log.say(&format!(
                            "  {} {}",
                            log.paint(Tone::Ok, log.glyph_ok()),
                            log.paint(Tone::Bold, label)
                        ));
                    }
                    l.transport = Some(t.clone());
                    l.presence = Presence::Ready;
                    let is_direct = l.direct;
                    let direct_route = l.direct_route;
                    if let Some(p) = l.peer.clone() {
                        let log = log.clone();
                        let host = host.clone();
                        tokio::spawn(async move {
                            // ICE may renominate; retry briefly (mirrors the
                            // browser's _detectRoute attempts) so fast transfers
                            // still get a route line before the process exits.
                            for _ in 0..6 {
                                tokio::time::sleep(Duration::from_millis(400)).await;
                                if let Some(r) = p.route().await {
                                    // CRITICAL: the route label is the value-prop,
                                    // direct vs relayed. Always shown, even under -q.
                                    log.debug(&format!(
                                        "    {}",
                                        log.paint(Tone::Dim, &format!("route: {}", p.route_shown(&r).await))
                                    ));
                                    // Relay honesty (§3.3): the quiet `route:` line
                                    // is legible but not loud. When the route is
                                    // actually the TURN relay, print the honest
                                    // one-line banner so the user is never unaware
                                    // they're on a middleman path. CRITICAL.
                                    if r == filament_transport::net::ROUTE_RELAY {
                                        log.critical(&format!("    {}", host.relay_banner()));
                                    }
                                    break;
                                }
                            }
                        });
                    } else if is_direct {
                        log.debug(&format!(
                            "    {}",
                            log.paint(
                                Tone::Dim,
                                &format!(
                                    "route: {}",
                                    crate::conn::shown_direct_route(direct_route, &t)
                                )
                            )
                        ));
                    }
                }
                // Warm-reuse readiness: proactively prove our identity to a KNOWN
                // peer on a RELAY/WebRTC link (a DIRECT link is born-verified at
                // adoption, so it skips this). `send_cmd` already does this on its
                // active transfer link (the ChannelReady proof ~5205); the daemon
                // must too, otherwise a passively-held link reaches `✓` but neither
                // end ever sets `verified_name`, so `warm_link_for` rejects it and
                // the FIRST ssh/pty/netcat to an idle paired peer eats a full cold
                // establish. Symmetric by construction: both daemons send, both
                // verify (the `pair-proof` handler below), both can then warm-reuse.
                // No guard, mirroring send_cmd: re-proving on a reconnect is
                // harmless and just refreshes trust.
                let proof_creds = conn.link(&pid).and_then(|l| {
                    if l.direct {
                        return None;
                    }
                    let (_n, sec) = l.expected_secret.clone()?;
                    Some((sec, l.uid.clone().unwrap_or_default(), l.peer.clone()))
                });
                if let Some((sec, uid, peer)) = proof_creds {
                    if let Some((my_fp, their_fp)) = match peer {
                        Some(p) => p.fingerprints().await,
                        None => None,
                    } {
                        let mac =
                            proof_for(&sec, &conn.my_uid, &conn.my_uid, &uid, &my_fp, &their_fp);
                        let _ = t
                            .send_control(&json!({ "type": "pair-proof", "mac": mac }))
                            .await;
                    }
                }
                // L1-a: on the `recv <code>` path, this peer is a CANDIDATE sender.
                // Mint its own ephemeral ceremony (bounded) and arm its per-peer
                // budget plus the overall backstop. The progression block (top of
                // loop) drives every candidate independently; file-offers are not
                // accepted until ONE peer's ceremony confirms (`recv_pake_done`),
                // and then only from that authenticated peer. A stored pairing
                // secret authenticates that known device, but does not prove it
                // minted this one-time code, so every candidate still runs PAKE.
                if recv_code_path && !recv_pake_done {
                    if st.recv_cers.contains_key(&pid) {
                        // Ceremony already minted (its PAKE traffic arrived first);
                        // just make sure its budgets are armed.
                        st.recv_deadlines
                            .entry(pid.clone())
                            .or_insert_with(|| Instant::now() + recv_pake_budget);
                        recv_pake_overall_deadline
                            .get_or_insert_with(|| Instant::now() + recv_pake_budget);
                    } else if st.recv_cers.len() < RECV_MAX_CANDIDATES {
                        if let Some((pw, np)) = &recv_pake_template {
                            st.recv_cers.insert(
                                pid.clone(),
                                Ceremony::new(
                                    pw,
                                    np,
                                    crate::recv::ceremony::pair_v2_caps(),
                                    filament_id::IntroScope::Device.to_byte(),
                                ),
                            );
                            st.recv_deadlines
                                .insert(pid.clone(), Instant::now() + recv_pake_budget);
                            // Once per receive, not once per candidate in the room.
                            if recv_pake_overall_deadline.is_none() {
                                log.say(&log.paint(Tone::Dim, "  authenticating..."));
                            }
                            recv_pake_overall_deadline
                                .get_or_insert_with(|| Instant::now() + recv_pake_budget);
                        }
                    }
                }
            }
            Ev::Control(pid, v) => match {
                // A sender reads these link-wide frames too: copy them to any
                // warm send riding this link (`l2::warm_send`).
                l2::warm_send::copy_link_frame(&pid, &v);
                log_ctl_rx(&pid, v["type"].as_str(), log.as_ref())
            } {
                // An answer to a warm send's offer belongs to that send, not to
                // this loop: hand it over and act on nothing.
                Some("file-accept" | "file-decline" | "file-pending" | "delivery-ack")
                    if l2::warm_send::route_answer(&pid, &v) => {}
                // Local discovery hello: remember the peer's addresses and key.
                // Only from a link whose identity is proven by its pair secret;
                // a fleet link before its certificate, or a code link, is not.
                // Checking the name against devices.json (a read) and storing
                // the addresses (a write, an fsync and a rename of the LAN
                // peer file) wait for the disk: off the loop, in arrival
                // order (StoreLane). Nothing is answered, so nothing waits.
                Some(tunlion_lan::record::HELLO_TYPE) => {
                    let who = conn.link(&pid).filter(|l| l.trusted).and_then(|l| l.verified_name.clone());
                    match (conn.lan.clone(), who) {
                        (Some(svc), Some(name)) => {
                            let (host, v, pid) = (host.clone(), v.clone(), pid.clone());
                            store_lane.write(move || {
                                let paired = host
                                    .devices_load()
                                    .iter()
                                    .any(|(n, _)| n.eq_ignore_ascii_case(&name));
                                let learned = paired && svc.learn(&name, &v);
                                StoreDone::LanLearned { pid, name, paired, learned }
                            });
                        }
                        _ => log.debug(&format!("lan: hello from {pid} ignored (identity not proven)")),
                    }
                }
                // The post-PAKE promotion's handoff: the sender asks us to move
                // to the direct link at its frame boundary (crate::handoff).
                Some("path-promote" | "path-promoted" | "path-declined" | "path-stay") => {
                    let _ = conn.on_promote_control(&pid, &v).await;
                }
                // L3 (serve_tun): the peer announced its overlay IP. Route that IP
                // to this link and start pumping its datagrams into our TUN. Only
                // when we run an overlay ourselves; ignored otherwise.
                // Check BEFORE the catch-all guard so announces that race ahead of
                // link creation are cached in l3_seen for replay on ChannelReady.
                // The peer's half of the link challenge (transports with no
                // RFC-5705 exporter). Store it, then send everything that was
                // waiting on a binding: our announce, and our fleet-hello.
                // Fleet policy relayed by a sibling. Only ops the OWNER signed
                // survive `merge_owner_cap_ops`, so a peer can relay policy but
                // never author it.
                // The merge is a locked read-modify-write of devices.json with
                // an fsync (when the batch is not empty), and every verified
                // hello re-pushes the policy: off the loop, in order
                // (StoreLane).
                Some("fleet-policy") => {
                    if let Some(ops) = v["ops"].as_array().filter(|ops| !ops.is_empty()) {
                        let (store, ops, pid) = (ports.store.clone(), ops.clone(), pid.clone());
                        store_lane.write(move || StoreDone::PolicyMerged {
                            new_ops: store.merge_owner_cap_ops(&ops),
                            pid,
                        });
                    }
                }
                #[cfg(feature = "mesh")]
                Some("l3-nonce") => {
                    match v["nonce"].as_str().map(unb64) {
                        // A challenge is answered only when the peer chose it:
                        // one equal to a nonce we issued is refused and nothing
                        // is bound or signed from it (recv/fleet_bind.rs).
                        Some(Ok(nonce))
                            if nonce.len() >= 16
                                && fleet_bind::accept_peer_nonce(
                                    &nonce,
                                    bind_ours.values().map(|n| n.as_slice()),
                                    bind_retired.values(),
                                )
                                .is_err() =>
                        {
                            fleet_step(
                                log.as_ref(),
                                daemon,
                                fleet_trace.as_deref(),
                                &conn,
                                &pid,
                                "ignored",
                                fleet_bind::REFLECTED_CHALLENGE,
                                "none",
                                "none",
                            );
                            fleet_hello_note(
                                log.as_ref(),
                                fleet_trace.as_deref(),
                                &format!(
                                    "fhello-bind pid={pid} event=challenge-refused why={}",
                                    fleet_bind::REFLECTED_CHALLENGE
                                ),
                            );
                        }
                        Some(Ok(nonce)) if nonce.len() >= 16 => {
                            if ports.identity.fleet_rv().is_some() {
                                fleet_step(
                                    log.as_ref(),
                                    daemon,
                                    fleet_trace.as_deref(),
                                    &conn,
                                    &pid,
                                    "recv-nonce",
                                    &format!("ok nonce={}", nonce_prefix(&nonce)),
                                    "dtls",
                                    "none",
                                );
                            }
                            bind_theirs.insert(pid.clone(), nonce);
                            if let Some(t) = conn.transport_of(&pid) {
                                let link_fps = link_fingerprints(&conn, &pid).await;
                                if let Some(sign_cb) =
                                    signing_binding(&t, &pid, &bind_theirs, link_fps.as_ref())
                                {
                                    #[cfg(feature = "mesh")]
                                    if let Some(l3) = l3.as_ref() {
                                        if let Some(ann) = l3.make_announce(&sign_cb) {
                                            let _ = t.send_control(&ann.to_json()).await;
                                        }
                                    }
                                    // Answer EVERY nonce with a fresh hello, even
                                    // one we have already greeted. A repeat nonce
                                    // means the peer could not verify what we sent
                                    // (its challenge had not reached us when we
                                    // signed) and is asking again. Honouring
                                    // the hello marker here would leave it waiting
                                    // forever for a proof we refuse to re-send.
                                    // Not gated on our own verdict of the peer: the
                                    // peer re-sends its nonce (bounded) exactly when
                                    // it has not verified US, and only a hello
                                    // answers that.
                                    if cfg!(feature = "fleet") {
                                        if let Ok(hello) = ports
                                            .identity
                                            .make_fleet_hello(&sign_cb, &ports.env.display_name)
                                        {
                                            let sent = t.send_control(&hello).await.is_ok();
                                            if let (true, Some(e)) = (sent, link_epoch(&conn, &pid)) {
                                                fleet_standing.greeted(&pid, e);
                                            }
                                            fleet_step(
                                                log.as_ref(),
                                                daemon,
                                                fleet_trace.as_deref(),
                                                &conn,
                                                &pid,
                                                "sent-hello",
                                                if sent { "nonce-answer" } else { "send-failed" },
                                                cb_kind(&t),
                                                "none",
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        // A short or malformed nonce is refused rather than used:
                        // a peer that picks a weak challenge would weaken OUR
                        // replay protection, not theirs.
                        _ => {
                            log.debug(&format!(
                                "l3-nonce from {pid} ignored: missing or too short"
                            ));
                            if ports.identity.fleet_rv().is_some() {
                                fleet_step(
                                    log.as_ref(),
                                    daemon,
                                    fleet_trace.as_deref(),
                                    &conn,
                                    &pid,
                                    "recv-nonce",
                                    "missing-or-short",
                                    "none",
                                    "none",
                                );
                            }
                        }
                    }
                }
                // Fleet auto-mesh: a same-owner device is presenting its
                // certificate. Three things must hold together (fleet.rs): live
                // possession bound to THIS link, a certificate chaining to OUR
                // owner key, and both naming the same device key. Anything less
                // and the link stays unverified, so it never gains a route.
                #[cfg(feature = "fleet")]
                Some(fleet::HELLO) => {
                    let link_fps = link_fingerprints(&conn, &pid).await;
                    let hello_t = conn.transport_of(&pid);
                    // Every binding this hello may verify against: the exporter,
                    // or our current nonce then any retired nonce still inside
                    // its TTL, each over THIS link's DTLS fingerprint pair.
                    let hello_cbs: Vec<Vec<u8>> = match hello_t.as_ref() {
                        None => Vec::new(),
                        Some(t) => match t.channel_binding() {
                            Some(x) => vec![x],
                            None => fleet_bind::verify_candidates(
                                bind_ours.get(&pid).map(|n| n.as_slice()),
                                bind_retired.get(&pid),
                                Instant::now(),
                                |n| nonce_binding(t, link_fps.as_ref(), n),
                            ),
                        },
                    };
                    let cb = hello_cbs.first().cloned();
                    let owner = ports.identity.fleet_owner_pub();
                    // What this hello's binding decision rested on, for the
                    // `fhello-verdict` line every arm below emits exactly once.
                    let fhello_ctx = fleet_hello_context(
                        &pid,
                        hello_t.as_ref(),
                        cb.is_some(),
                        bind_ours.contains_key(&pid),
                        bind_theirs.contains_key(&pid),
                        link_fps.as_ref(),
                        bind_source.get(&pid).copied(),
                        bind_resets.get(&pid).copied().unwrap_or(0),
                        &v,
                    );
                    // Release this extra handle now: the arms below may drop the
                    // link, and its close must not wait on a clone held here.
                    let hello_had_transport = hello_t.is_some();
                    let hello_cb = match &hello_t {
                        Some(t) if cb.is_some() => cb_kind(t),
                        _ => "none",
                    };
                    let claimed_dev: String = identity::DeviceCert::from_json(&v["cert"])
                        .map(|c| hex::encode(c.device_pub).chars().take(16).collect())
                        .unwrap_or_else(|| "none".into());
                    drop(hello_t);
                    // A sibling link (met on the fleet channel, no pair secret):
                    // the only kind the owner's roster governs. A paired link
                    // carries its own, pairwise, authorization and is unchanged.
                    let sibling_link = crate::recv::fleet::shaped_link(
                        &conn,
                        &pid,
                        ports.identity.fleet_rv().as_deref(),
                    );
                    match (cb, owner) {
                        (Some(cb), Some(owner)) => {
                            let now_s = identity::now_secs();
                            let mut verdict = fleet::verify_hello(&v, &cb, &owner, now_s);
                            for (i, alt) in hello_cbs.iter().enumerate().skip(1) {
                                if verdict.is_ok() {
                                    break;
                                }
                                verdict = fleet::verify_hello(&v, alt, &owner, now_s);
                                if verdict.is_ok() {
                                    log.debug(&format!(
                                        "fleet-hello from {pid} verified with retired nonce #{i}"
                                    ));
                                }
                            }
                            #[cfg(feature = "mesh")]
                            let own_device_pub: Option<[u8; 32]> = host.overlay_pubkey().ok();
                            #[cfg(not(feature = "mesh"))]
                            let own_device_pub: Option<[u8; 32]> = None;
                            match verdict {
                                // A verified hello carrying this device's own key
                                // is never admitted as a peer.
                                Ok(ok) if fleet_bind::is_own_device(&ok.device_pub, own_device_pub) => {
                                    fleet_unlisted_hellos.remove(&pid);
                                    log.debug(&format!(
                                        "fleet-hello from {pid} refused: {}",
                                        fleet_bind::OWN_DEVICE_KEY
                                    ));
                                    fleet_hello_note(
                                        log.as_ref(),
                                        fleet_trace.as_deref(),
                                        &format!(
                                            "fhello-verdict {fhello_ctx} outcome=refused why={} dev={}",
                                            fleet_bind::OWN_DEVICE_KEY,
                                            hex::encode(ok.device_pub)
                                        ),
                                    );
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        "refused",
                                        fleet_bind::OWN_DEVICE_KEY,
                                        hello_cb,
                                        &hex::encode(ok.device_pub)[..16],
                                    );
                                    fleet_pending.remove(&pid);
                                    fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                                    // Drop first: its close releases a sync task parked in a write.
                                    conn.drop_link(&pid);
                                    sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                                }
                                Ok(ok)
                                    if sibling_link
                                        && !ports.identity.device_cert_revoked(&ok.device_pub)
                                        && !ports.identity.sibling_admissible(&ok.device_pub) =>
                                {
                                    // Certificate fine, owner roster silent on
                                    // it: not admitted. Re-tried on the next
                                    // accepted roster (see fleet_unlisted_hellos).
                                    log.debug(&format!(
                                        "fleet-hello from {pid} held: not listed in the owner's roster"
                                    ));
                                    fleet_hello_note(
                                        log.as_ref(),
                                        fleet_trace.as_deref(),
                                        &format!(
                                            "fhello-verdict {fhello_ctx} outcome=held why=not-in-owner-roster dev={}",
                                            hex::encode(ok.device_pub)
                                        ),
                                    );
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        "held",
                                        "not-in-owner-roster",
                                        hello_cb,
                                        &hex::encode(ok.device_pub)[..16],
                                    );
                                    fleet_unlisted_hellos.insert(
                                        pid.clone(),
                                        DeferredControl {
                                            value: v.clone(),
                                            source: event_source,
                                        },
                                    );
                                }
                                Ok(ok) if ports.identity.device_cert_revoked(&ok.device_pub) => {
                                    fleet_unlisted_hellos.remove(&pid);
                                    log.debug(&format!(
                                        "fleet-hello from {pid} refused: device revoked (device {})",
                                        hex::encode(ok.device_pub)
                                    ));
                                    fleet_hello_note(
                                        log.as_ref(),
                                        fleet_trace.as_deref(),
                                        &format!(
                                            "fhello-verdict {fhello_ctx} outcome=refused why=device-revoked dev={}",
                                            hex::encode(ok.device_pub)
                                        ),
                                    );
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        "refused",
                                        "device-revoked",
                                        hello_cb,
                                        &hex::encode(ok.device_pub)[..16],
                                    );
                                    fleet_pending.remove(&pid);
                                    fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                                    // Drop first: its close releases a sync task parked in a write.
                                    conn.drop_link(&pid);
                                    sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                                }
                                Ok(ok) => {
                                    fleet_unlisted_hellos.remove(&pid);
                                    // verified_name is the CAP-STORE KEY, so it is
                                    // resolved from the PROVEN certificate key, never
                                    // from the name the peer sent. A peer that could
                                    // name itself could name itself after a device
                                    // that holds grants.
                                    let proven_name =
                                        ports.identity.device_name_for_pub(&ok.device_pub);
                                    // The verdict, stamped with the binding epoch it
                                    // was earned on, and the link's sibling standing.
                                    // The ceiling comes from the RECORD, which is
                                    // what `tunlion grant` edits. Hardcoding it
                                    // empty made auto-mesh peers ungrantable: the
                                    // grant landed in devices.json and the live
                                    // link kept refusing, so `grant` silently did
                                    // nothing for exactly the devices this feature
                                    // adds. A sibling we hold no record for still
                                    // gets nothing, which is the intended
                                    // reachability-without-capability default.
                                    let fresh = admit_verified_fleet_hello(
                                        &mut conn,
                                        &mut fleet_standing,
                                        &mut fleet_verified,
                                        &pid,
                                        proven_name.clone(),
                                        ok.owner_pub,
                                        ok.device_pub,
                                        ok.cert_expires,
                                    );
                                    // Overwritten below by the fresh-hello decision.
                                    let mut fhello_outcome =
                                        String::from("outcome=admitted why=repeat-hello-on-verified-link");
                                    // Identity has settled: replay whatever arrived
                                    // while it had not. This belongs HERE, beside
                                    // the insert, not in the `fresh` branch below:
                                    // the deferral waits on "verified", and a link
                                    // that re-verifies is verified just the same.
                                    {
                                        let replay: Vec<_> = fleet_deferred_offers
                                            .iter()
                                            .filter(|(p, _, _)| p == &pid)
                                            .cloned()
                                            .collect();
                                        fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                                        for (p, ov, _) in replay {
                                            log.debug(&format!(
                                                "fleet: replaying offer deferred while {p} was unverified"
                                            ));
                                            let _ = tx.send(ov.into_event(&p));
                                        }
                                    }
                                    // Reachability, NOT capability: an empty
                                    // ceiling. The link forms, warm-hold keeps it
                                    // and L3 routes to it, while transfer, shell
                                    // and mount still need their own grant. The
                                    // link was admitted above, with the verdict.
                                    // Answer once, so a mutual hello terminates.
                                    // Signed like every outgoing hello: over the
                                    // binding the PEER verifies with (its nonce,
                                    // `signing_binding`), never over ours. With no
                                    // peer nonce yet there is nothing to sign; the
                                    // peer's own challenge retry delivers one and
                                    // the `l3-nonce` arm answers it. "Once" is per
                                    // binding epoch: a hello we sent on an older
                                    // binding was signed over one the peer no
                                    // longer verifies with, so it is owed again.
                                    if fleet_standing.hello_owed(&pid, link_epoch(&conn, &pid)) {
                                        if let Some(t) = conn.transport_of(&pid) {
                                            if let Some(sign_cb) =
                                                signing_binding(&t, &pid, &bind_theirs, link_fps.as_ref())
                                            {
                                                if let Ok(hello) = ports
                                                    .identity
                                                    .make_fleet_hello(&sign_cb, &ports.env.display_name)
                                                {
                                                    let sent = t.send_control(&hello).await.is_ok();
                                                    if let (true, Some(e)) = (sent, link_epoch(&conn, &pid)) {
                                                        fleet_standing.greeted(&pid, e);
                                                    }
                                                    fleet_step(
                                                        log.as_ref(),
                                                        daemon,
                                                        fleet_trace.as_deref(),
                                                        &conn,
                                                        &pid,
                                                        "sent-hello",
                                                        if sent { "answer-once" } else { "send-failed" },
                                                        cb_kind(&t),
                                                        "none",
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    // Re-announce our overlay address: an announce
                                    // that arrived while this link was unverified
                                    // was DROPPED (below), so without this the
                                    // route would never form.
                                    #[cfg(feature = "mesh")]
                                    if let Some(l3) = l3.as_ref() {
                                        if let Some(t) = conn.transport_of(&pid) {
                                            if let Some(sign_cb) = signing_binding(
                                                &t,
                                                &pid,
                                                &bind_theirs,
                                                link_fps.as_ref(),
                                            ) {
                                                if let Some(ann) = l3.make_announce(&sign_cb) {
                                                    let _ = t.send_control(&ann.to_json()).await;
                                                }
                                            }
                                        }
                                    }
                                    // Fleet policy push. Enrollment seeds a device
                                    // once; grants made LATER would never reach it,
                                    // so re-push on every verified hello. The peer
                                    // verifies each op against the owner key it
                                    // already holds, and merging is idempotent, so
                                    // repeating this is cheap and self-healing.
                                    {
                                        let ops = ports.store.owner_signed_cap_ops();
                                        if !ops.is_empty() {
                                            if let Some(t) = conn.transport_of(&pid) {
                                                let _ = t
                                                    .send_control(&json!({
                                                        "type": "fleet-policy",
                                                        "ops": ops,
                                                    }))
                                                    .await;
                                            }
                                        }
                                    }
                                    if fresh {
                                        // Proven petname when we have one; otherwise
                                        // the claimed display name, presentation only.
                                        let shown =
                                            proven_name.clone().unwrap_or(ok.claimed_name.clone());
                                        // Record the sibling so `tunlion devices`
                                        // can show the fleet. Deliberately with NO
                                        // pair secret: host.devices_load() filter-maps on
                                        // `secret`, so this record can never become a
                                        // channel subscription or a dial target. It is
                                        // an INDEX ENTRY, not an authorization, and the
                                        // empty ceiling it carries matches the link's.
                                        fhello_outcome = format!(
                                            "outcome=admitted why=proven-name name={:?}",
                                            shown
                                        );
                                        if proven_name.is_none() {
                                            // Transplant refusal: compare the SANITIZED
                                            // name -- the store keys on the sanitized
                                            // form, so "laptop " or control-char variants
                                            // must match "laptop" here, not slip past to
                                            // land on it in the write below. Bounded to
                                            // the same length the other network-supplied
                                            // strings get: the name is peer-controlled, and
                                            // an unbounded one would be a log/record flood.
                                            let shown: String = ports
                                                .store
                                                .sanitize_device_name(&shown)
                                                .chars()
                                                .take(64)
                                                .collect();
                                            // A claimed name matching an EXISTING record
                                            // is never indexed under. The store pin
                                            // below would refuse the write anyway; this
                                            // refuses before attempting it and never
                                            // binds the link to the name.
                                            let name_taken =
                                                std::fs::read_to_string(ports.store.devices_path())
                                                    .ok()
                                                    .and_then(|raw| {
                                                        serde_json::from_str::<Value>(&raw).ok()
                                                    })
                                                    .and_then(|v| v.as_array().cloned())
                                                    .map(|arr| {
                                                        arr.iter().any(|d| {
                                                            d["name"].as_str()
                                                                == Some(shown.as_str())
                                                        })
                                                    })
                                                    .unwrap_or(false);
                                            fhello_outcome = format!(
                                                "outcome=admitted why=unindexed-no-cert name={:?}",
                                                shown
                                            );
                                            if name_taken {
                                                // The link stays verified; only the
                                                // name is not adopted. Never logged as
                                                // `refused`, which means not admitted.
                                                fhello_outcome = format!(
                                                    "outcome=admitted why=name-refused-existing-record name={:?}",
                                                    shown
                                                );
                                                // A REFUSAL, not chatter: a peer tried to
                                                // take over another device's identity. Emitted
                                                // at Critical so `-q` cannot hide it, with a
                                                // STABLE TOKEN first so gates and log
                                                // pipelines match on structure rather than on
                                                // prose that a later edit may reword.
                                                log.critical(&format!(
                                                    "l2: refuse reason=name-taken claimed='{shown}' existing='{shown}' (this is not the device paired under that name)"
                                                ));
                                            } else if let Some(cert) =
                                                identity::DeviceCert::from_json(&v["cert"])
                                            {
                                                // Strict: a peer-asserted name may never
                                                // take over a pinned identity (F1).
                                                //
                                                // Off the loop (StoreLane): this is a
                                                // locked read-modify-write of
                                                // devices.json with an fsync, and run
                                                // here it held the loop for as long as
                                                // the disk took, on every first hello
                                                // from a sibling with no record. The
                                                // link is bound to the stored name
                                                // when the write reports back (the
                                                // store-lane stretch at the top of the
                                                // loop), and only if it is still this
                                                // link, proven by this device key.
                                                // The name is still the PROVEN one: it
                                                // comes from the certificate verified
                                                // here.
                                                fhello_outcome = format!(
                                                    "outcome=admitted why=indexing name={:?}",
                                                    shown
                                                );
                                                if fleet_indexing.insert(ok.device_pub) {
                                                    let store = ports.store.clone();
                                                    let generation = conn
                                                        .link(&pid)
                                                        .map(|l| l.generation)
                                                        .unwrap_or_default();
                                                    let (pid, device_pub, shown) =
                                                        (pid.clone(), ok.device_pub, shown.clone());
                                                    store_lane.write(move || {
                                                        let result = store
                                                            .devices_upsert_atomic(
                                                                &shown,
                                                                None,
                                                                Some(&cert),
                                                                Some(&[]),
                                                                Some(identity::IntroScope::Device.to_byte()),
                                                                None,
                                                                None,
                                                                false,
                                                            )
                                                            .map_err(|e| e.to_string());
                                                        StoreDone::FleetIndexed {
                                                            pid,
                                                            generation,
                                                            device_pub,
                                                            shown,
                                                            result,
                                                        }
                                                    });
                                                }
                                            }
                                        }
                                        // The overlay route was installed at announce
                                        // time, when this link had no name yet, so its
                                        // MagicDNS entry still reads as the placeholder.
                                        // Correct it now that the certificate has named
                                        // the device.
                                        #[cfg(feature = "mesh")]
                                        if let Some(l3) = l3.as_ref() {
                                            if l3.rename_peer(&pid, &sanitize_host(&shown)).await {
                                                l3.refresh_hosts().await;
                                            }
                                        }
                                        log.say(&format!("fleet device '{shown}' joined the mesh"));
                                        // A link to a fleet peer is the only
                                        // chance a joined device gets to reach a
                                        // primary. Ask here rather than on a
                                        // timer: a device that is only
                                        // occasionally connected would otherwise
                                        // tick past its own expiry while offline.
                                        ports
                                            .identity
                                            .maybe_request_cert_renewal(&conn, &pid)
                                            .await;
                                    }
                                    fleet_hello_note(
                                        log.as_ref(),
                                        fleet_trace.as_deref(),
                                        &format!(
                                            "fhello-verdict {fhello_ctx} {fhello_outcome} fresh={fresh} dev={}",
                                            hex::encode(ok.device_pub)
                                        ),
                                    );
                                    let fhello_why = fhello_outcome
                                        .split_whitespace()
                                        .find_map(|w| w.strip_prefix("why="))
                                        .unwrap_or("unknown");
                                    // `refused` is reserved for a hello that was
                                    // NOT admitted. A name collision admits the
                                    // link under its proven key and only refuses
                                    // the name, so it is `admitted`.
                                    let (fhello_step, fhello_reason) =
                                        if fhello_why == "name-refused-existing-record" {
                                            ("admitted", "name-refused")
                                        } else {
                                            ("verified", fhello_why)
                                        };
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        fhello_step,
                                        fhello_reason,
                                        hello_cb,
                                        &hex::encode(ok.device_pub)[..16],
                                    );
                                }
                                Err(e) => {
                                    log.debug(&format!("fleet-hello from {pid} rejected: {e}"));
                                    fleet_hello_note(
                                        log.as_ref(),
                                        fleet_trace.as_deref(),
                                        &format!(
                                            "fhello-verdict {fhello_ctx} outcome=rejected why={:?}",
                                            e.to_string()
                                        ),
                                    );
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        "dropped",
                                        "verify-failed",
                                        hello_cb,
                                        &claimed_dev,
                                    );
                                    fleet_pending.remove(&pid);
                                    fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                                    // Drop first: its close releases a sync task parked in a write.
                                    conn.drop_link(&pid);
                                    sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                                }
                            }
                        }
                        (cb, owner) => {
                            log.debug(&format!(
                                "fleet-hello from {pid} ignored: no channel binding or no owner key"
                            ));
                            let why = if owner.is_none() {
                                "no-owner-key"
                            } else if !hello_had_transport {
                                "no-transport"
                            } else if cb.is_none() && !bind_ours.contains_key(&pid) {
                                "no-exporter-and-no-own-l3-nonce"
                            } else if cb.is_none() && link_fps.is_none() {
                                "no-exporter-and-no-dtls-fingerprints"
                            } else {
                                "no-binding"
                            };
                            fleet_hello_note(
                                log.as_ref(),
                                fleet_trace.as_deref(),
                                &format!("fhello-verdict {fhello_ctx} outcome=ignored why={why}"),
                            );
                            fleet_step(
                                log.as_ref(),
                                daemon,
                                fleet_trace.as_deref(),
                                &conn,
                                &pid,
                                "ignored",
                                why,
                                hello_cb,
                                &claimed_dev,
                            );
                        }
                    }
                }
                // A sibling's daemon brokered a private meeting place for one of
                // its one-shots. Join it, so the one-shot meets exactly us.
                //
                // ONLY from a link whose certificate we already verified. The
                // secret grants a meeting place and, on that place, the ordinary
                // known-device proof, so accepting one from an unverified link
                // would let mere presence on the fleet channel manufacture a
                // trusted-looking peering, which is the one thing this design says
                // presence must never buy.
                #[cfg(feature = "fleet")]
                Some("fleet-rendezvous") if fleet_verified.contains(&pid) => {
                    match v["secret"].as_str() {
                        Some(sec) if hex::decode(sec).map(|b| b.len()).ok() == Some(32) => {
                            let ch = host.channel_of(sec);
                            // Who brokered it, as PROVEN on this link by its
                            // fleet-hello. A link verified but missing any of
                            // these is not one to accept a meeting place from.
                            let broker = conn.link(&pid).and_then(|l| {
                                Some(crate::recv::revocation::BrokeredBy {
                                    device_pub: l.identity_device_pub?,
                                    owner_pub: l.identity_user_pub?,
                                    expires: l.identity_cert_expires?,
                                    name: l.verified_name.clone(),
                                })
                            });
                            match broker {
                                None => log.debug(&format!(
                                    "fleet-rendezvous from {pid} ignored: no proven identity on the link"
                                )),
                                // A meeting place is only as good as the sibling
                                // that brokered it: none from a revoked one. The
                                // link stops counting as verified, so this check
                                // (and its store read) runs once per link, and
                                // the sweep it requests closes it.
                                Some(broker)
                                    if ports.identity.device_cert_revoked(&broker.device_pub) =>
                                {
                                    fleet_verified.remove(&pid);
                                    fleet_standing.forget(&pid);
                                    revocation_sweep_now = true;
                                    log.debug(&format!(
                                        "fleet-rendezvous from {pid} refused: device revoked"
                                    ));
                                }
                                Some(broker) if !sess.channels.contains(&ch) => {
                                    sess.channels.push(ch.clone());
                                    let _ = sio
                                        .emit("subscribe", json!({ "channels": [ch.clone()] }))
                                        .await;
                                    brokered.insert(ch, (sec.to_string(), broker));
                                    log.debug(&format!(
                                        "fleet-rendezvous: joined a brokered channel for {pid}"
                                    ));
                                }
                                Some(_) => {}
                            }
                        }
                        _ => log.debug("fleet-rendezvous: ignored a malformed secret"),
                    }
                }
                #[cfg(feature = "mesh")]
                Some("l3-announce") if l3.is_some() => {
                    // A fleet link that has not proven its certificate gets NO
                    // overlay route, and its announce is not even cached for
                    // replay. Otherwise mere presence on the meeting point would
                    // buy an IP route, which is the one thing the design says
                    // presence must never buy.
                    if crate::recv::fleet::identity_pending(
                        &conn,
                        &pid,
                        fleet_pending.contains(&pid),
                        fleet_verified.contains(&pid),
                    ) {
                        log.debug(&format!(
                            "l3-announce from unverified fleet link {pid} ignored"
                        ));
                        continue;
                    }
                    match Announce::from_json(&v) {
                        Ok(ann) => {
                            l3_seen.insert(pid.clone(), ann.clone());
                            // Try to process immediately if transport is available.
                            if let Some(l3) = l3.as_ref() {
                                let link_fps = link_fingerprints(&conn, &pid).await;
                                match conn.transport_of(&pid).and_then(|t| {
                                    in_binding(&t, &pid, &bind_ours, link_fps.as_ref())
                                        .map(|cb| (t, cb))
                                }) {
                                    Some((t, cb)) => match ann.verify(&cb) {
                                        Ok(ip) => {
                                            // Our own overlay key, from a peer: never
                                            // a route to install.
                                            if fleet_bind::is_own_device(
                                                &ann.pubkey,
                                                host.overlay_pubkey().ok(),
                                            ) {
                                                log.debug(&format!(
                                                    "  l3-announce from {pid} ignored: {}",
                                                    fleet_bind::OWN_DEVICE_KEY
                                                ));
                                                fleet_step(
                                                    log.as_ref(),
                                                    daemon,
                                                    fleet_trace.as_deref(),
                                                    &conn,
                                                    &pid,
                                                    "ignored",
                                                    concat!("announce-", "own-device-key"),
                                                    "none",
                                                    "none",
                                                );
                                                continue;
                                            }
                                            // The overlay key IS the device key: a
                                            // revoked or forgotten device gets no route.
                                            if overlay_key_refused(
                                                &ports,
                                                host.as_ref(),
                                                &ann.pubkey,
                                            ) {
                                                log.debug(&format!(
                                                    "  l3-announce from {pid} ignored: its key is revoked here"
                                                ));
                                                continue;
                                            }
                                            // Seq check AFTER verify, never before, so an
                                            // unauthenticated message cannot poison the
                                            // last-seen map. verify() proves address-is-key,
                                            // channel binding and possession; none of those
                                            // stop a GENUINE announce captured on this
                                            // channel from being replayed onto it later,
                                            // which is an address rollback (see accept_seq).
                                            if !l3.accept_seq(&ann.pubkey, ann.seq).await {
                                                log.debug(&format!(
                                                    "  l3-announce from {pid} ignored: stale sequence {}",
                                                    ann.seq
                                                ));
                                                continue;
                                            }
                                            let who = conn
                                                .link(&pid)
                                                .map(|l| l.shown())
                                                .unwrap_or_default();
                                            // Verify-order fix: overlay key vs pinned cert check happens HERE at overlay establishment,
                                            // not at expose time. Possession-proven key already committed at expose time (provisional).
                                            // On mismatch, tear down with named error, never overwrite anchor.
                                            // Durable trust is written ONLY after this check passes.
                                            {
                                                let p = ports.store.devices_path();
                                                if let Ok(raw) = std::fs::read_to_string(&p) {
                                                    if let Ok(arr) =
                                                        serde_json::from_str::<Vec<Value>>(&raw)
                                                    {
                                                        if let Err(e) = identity::check_overlay_against_pinned_cert(&arr, &who, &ann.pubkey) {
                                                            log.say(&log.paint(Tone::Warn, &format!("  {}", e)));
                                                            // Tear down: do not add peer, do not overwrite anchor, clear provisional
                                                            ports.identity.clear_provisional_identity(&who);
                                                            continue;
                                                        }
                                                    }
                                                }
                                            }
                                            // Promote provisional identity to durable if present and matches overlay key
                                            if let Some(prov_cert) =
                                                ports.identity.load_provisional_identity(&who)
                                            {
                                                if let Err(e) = identity::provisional_promote_ok(
                                                    &prov_cert,
                                                    &ann.pubkey,
                                                ) {
                                                    log.say(&log.paint(
                                                        Tone::Warn,
                                                        &format!(
                                                            "  {} for device {} - clearing provisional, no anchor written",
                                                            e, who
                                                        ),
                                                    ));
                                                    ports.identity.clear_provisional_identity(&who);
                                                    // Do not add peer, no durable write
                                                    continue;
                                                }
                                                // Check takeover guard and scope-aware anchor before promoting
                                                {
                                                    // For promote, use Device-scope as fixed convention for pair
                                                    let scope =
                                                        filament_id::IntroScope::Device.to_byte();
                                                    match ports.store.promote_provisional_identity(
                                                        &who, &prov_cert, scope,
                                                    ) {
                                                        Ok(_) => {
                                                            // Write durable anchor only after overlay assertion passes
                                                            ports
                                                                .identity
                                                                .clear_provisional_identity(&who);
                                                        }
                                                        Err(e) => {
                                                            log.say(&log.paint(
                                                                Tone::Warn,
                                                                &format!(
                                                                    "  takeover guard at overlay establishment: {}",
                                                                    e
                                                                ),
                                                            ));
                                                            ports
                                                                .identity
                                                                .clear_provisional_identity(&who);
                                                            continue;
                                                        }
                                                    }
                                                }
                                            }
                                            let v4 = ann.addr_v4();
                                            if !crate::recv::fleet::route_ok(
                                                &conn,
                                                &pid,
                                                ann.relay_datagrams,
                                            ) {
                                                log.debug(&format!(
                                                    "  L3 route for {who} withheld: relayed link and peer does not advertise relay datagrams"
                                                ));
                                                l3.set_peer_subnets(&pid, &t, &[]).await;
                                                continue;
                                            }
                                            l3.add_peer(
                                                &pid,
                                                &who,
                                                ip.into(),
                                                Some(v4.into()),
                                                t.clone(),
                                            )
                                            .await;
                                            log.say_folded(&format!(
                                                "  {} L3 peer {who}.mesh ({ip} / {v4})",
                                                log.paint(Tone::Ok, log.glyph_ok())
                                            ));
                                            let store = ports.store.clone();
                                            let who_owned = who.to_string();
                                            tokio::spawn(async move {
                                                let _ = crate::sim_rt::run_blocking(move || {
                                                    store.devices_touch(&who_owned, Some(ip), Some(v4));
                                                })
                                                .await;
                                            });

                                            // Subnet routes, after the peer is on
                                            // the overlay. Three conditions, in
                                            // increasing cost: the advertisement
                                            // must be SIGNED (verify_routes, which
                                            // also covers seq so a withdrawn prefix
                                            // cannot be resurrected), this machine
                                            // must ACCEPT routes from this device,
                                            // and the owner must have GRANTED each
                                            // prefix by name.
                                            let advertised = ann.verify_routes(&cb);
                                            // NO EMPTY-SET SHORTCUT. An announce
                                            // carrying no routes is not "nothing
                                            // to do", it is a WITHDRAWAL, and
                                            // set_peer_subnets is a full
                                            // restatement of what this peer
                                            // carries. Skipping the block left a
                                            // withdrawn route installed forever:
                                            // the operator cleared
                                            // advertise-routes, the peer stopped
                                            // advertising, and the receiver kept
                                            // routing through it. For an exit
                                            // node that is not a stale entry, it
                                            // is a default route pointing into a
                                            // tunnel nobody is carrying, which
                                            // is indistinguishable from the
                                            // machine losing the internet.
                                            {
                                                let accept = host
                                                    .settings_get_str_for(
                                                        "accept-routes",
                                                        Some(&who),
                                                    )
                                                    .map(|v| v == "on" || v == "true")
                                                    .unwrap_or(false);
                                                // The OWNER's public key, which is
                                                // not the same as holding the
                                                // owner's signing key.
                                                //
                                                // FOUND BY RUNNING IT, not by a
                                                // test: `UserKey::load` returns
                                                // None on a JOINED device, because
                                                // a fleet member has no user
                                                // signing key. Deriving the
                                                // resource from it therefore made
                                                // every fleet member refuse every
                                                // route, which is precisely the
                                                // population subnet routes exist
                                                // for. The owner's PUBLIC key is
                                                // carried in the device's own
                                                // certificate, which the owner
                                                // signed, so a joined device knows
                                                // it without holding anything
                                                // secret.
                                                let owner_pk =
                                                    ports.identity.owner_pub_for_resources();
                                                let idev = conn
                                                    .link(&pid)
                                                    .and_then(|l| l.identity_device_pub);
                                                let iusr = conn
                                                    .link(&pid)
                                                    .and_then(|l| l.identity_user_pub);
                                                // A DELEGATED principal's authority
                                                // is its enrollment ceiling, which
                                                // the owner signed inside the
                                                // invitation and enrollment
                                                // verified. That is the same source
                                                // transfer and mount are authorized
                                                // from, so route reads it too.
                                                //
                                                // Why it is needed at all: no grant
                                                // can bind to a fleet member (a
                                                // CapOp targets the owner user key
                                                // that every member presents, so it
                                                // cannot name one device), which is
                                                // why `grant` refuses outright. With
                                                // only the cap-store path, a router
                                                // that is a fleet member could never
                                                // be authorized by any route at all.
                                                //
                                                // Read the ceiling from the PERSISTED
                                                // record, not from the link's
                                                // principal. Which admission path ran
                                                // decides what the link says: a peer
                                                // that reconnects through fleet-hello
                                                // is admitted by admit_fleet as
                                                // FleetSibling, which carries no caps
                                                // at all, while only a fresh
                                                // enrollment produces Delegated{caps}.
                                                // Matching on Delegated therefore
                                                // worked exactly once per join and
                                                // silently stopped after the first
                                                // reconnect. The stored ceiling is the
                                                // same source `devices` renders and
                                                // `grant` consults, so all three agree
                                                // by construction.
                                                //
                                                // SCOPED, not a bare yes. The ceiling
                                                // entries are `route:<cidr>`, taken
                                                // from the signed invitation, so this
                                                // asks whether the advertised prefix
                                                // is INSIDE one the owner allowed. A
                                                // bare `route` used to authorise every
                                                // prefix a member cared to advertise,
                                                // 0.0.0.0/0 included, which is an exit
                                                // node the owner never agreed to.
                                                let ceiling = host
                                                    .principal_ceiling_for(&who)
                                                    .unwrap_or_default();
                                                let cap_entries = host.cap_store();
                                                let cap_now = host.now_secs();
                                                let RouteAcceptance {
                                                    accepted: ok,
                                                    declined,
                                                } = accept_advertised(
                                                    &advertised,
                                                    RoutePolicy {
                                                        accept_routes: accept,
                                                        ceiling: &ceiling,
                                                        owner_pub: owner_pk,
                                                        cap_store: &cap_entries,
                                                        device_pub: idev,
                                                        user_pub: iusr,
                                                        now: cap_now,
                                                    },
                                                );
                                                if declined > 0 {
                                                    // Say so rather than silently
                                                    // dropping: an advertisement
                                                    // that vanishes without a word
                                                    // is indistinguishable from one
                                                    // that was never sent.
                                                    log.debug(&format!(
                                                        "  {declined} of {} route(s) from {who} not installed (accept-routes={accept}, or not granted)",
                                                        advertised.len()
                                                    ));
                                                }
                                                // ALWAYS restate, including the
                                                // empty case. set_peer_subnets is
                                                // a full restatement of what this
                                                // peer carries, so an empty list
                                                // is how a WITHDRAWAL is applied.
                                                // Skipping it left a withdrawn
                                                // route installed forever: the
                                                // operator ran
                                                // `set advertise-routes ''`, the
                                                // peer stopped advertising, and
                                                // the receiver kept routing
                                                // through it. With an exit node
                                                // that is not a stale route, it
                                                // is a machine with a default
                                                // route pointing into a tunnel
                                                // nobody is carrying.
                                                l3.set_peer_subnets(&pid, &t, &ok).await;
                                                if !ok.is_empty() {
                                                    log.say(&format!(
                                                        "  {} routes via {who}: {}",
                                                        log.paint(Tone::Ok, log.glyph_ok()),
                                                        ok.join(", ")
                                                    ));
                                                }
                                            }
                                        }
                                        Err(e) => log.debug(&log.paint(
                                            Tone::Warn,
                                            &format!("  L3 announce rejected: {e}"),
                                        )),
                                    },
                                    // Transport not installed yet: kept in l3_seen, replayed on ChannelReady.
                                    None => {}
                                }
                            }
                        }
                        Err(e) => log.debug(&format!("  L3 malformed announce: {e}")),
                    }
                }
                // The peer cannot answer our identity challenge (it holds no
                // certificate for its own key, or the challenge named its own
                // key). Identity will not resolve on this link, so the offer
                // hold that waits for it ends now and the offer goes to the
                // normal gate, the same decision the hold reaches on expiry.
                // Without this every code transfer from a device with no
                // identity sat 20 s (RECV_IDENTITY_HOLD_DEADLINE) before its
                // first byte. Only an answer to OUR outstanding nonce counts.
                Some("identity-unavailable") => {
                    let ours = identity_nonces
                        .get(&pid)
                        .map(|(n, _, _)| hex::encode(n))
                        .is_some_and(|n| Some(n.as_str()) == v["nonce"].as_str());
                    // Only the peer the transfer consent names can be
                    // classified: the code ceremony's bound peer, or the active
                    // room peer the operator accepted with -y / a daemon. A room
                    // bystander cannot answer for it, and an unanswered
                    // challenge must stay Pending (hold then fail closed), never
                    // quietly become anonymous.
                    let consented_peer = consented_identity_peer(
                        &conn,
                        &pid,
                        recv_code_path,
                        recv_pake_done,
                        yes,
                        daemon,
                    ).await;
                    if consented_peer {
                        // A certificate is the only identity fact this answer can
                        // settle. It is the PEER's own link saying it cannot
                        // prove one, so the consent already given (code, -y or
                        // daemon) names this link whether or not the nonce still
                        // matches: a challenge re-issued across a link rebuild
                        // can leave the peer answering an older nonce, and the
                        // old strict match turned that ordering race into a
                        // 20 s Pending hold that refused an allowed transfer.
                        // Identity state only ever becomes anonymous here;
                        // shell still needs an explicit pair grant.
                        let anonymous = conn
                            .link(&pid)
                            .is_some_and(|l| l.identity_state != cap::IdentityState::Resolved);
                        if ours {
                            identity_nonces.remove(&pid);
                            st.pending_proven.lock().unwrap().remove(&pid);
                        }
                        if anonymous {
                            if let Some(l) = conn.link_mut(&pid) {
                                l.identity_state = cap::IdentityState::ExplicitlyUnavailableAnonymous;
                            }
                            log.debug(&format!(
                                "  {pid} cannot prove an identity; explicit transfer consent makes it an anonymous transfer peer"
                            ));
                        }
                    } else if ours {
                        // The challenge was answered, but this is not the
                        // consented peer. Do not let it clear the real peer's
                        // hold or change any identity state.
                        log.debug(&format!(
                            "  ignoring identity-unavailable from non-consented peer {pid}"
                        ));
                    }
                }
                // #30: respond to identity nonce challenge by producing a
                // possession_sig (0x02) over the peer-provided nonce. The
                // challenger verifies and upgrades our binding to Proven.
                // Receive identity is not a mesh-only feature: the reduced
                // dispatch profile needs it to settle code-transfer identity.
                Some("identity-nonce-challenge") => {
                    // #30: shared responder (also used by send_cmd) proves
                    // device-key possession so the challenger upgrades us to Proven.
                    // A challenge that cannot be answered because the link has no
                    // transport is a DROP, and it used to be silent: the challenger
                    // then times out while we look idle, which is exactly the
                    // asymmetry that made an unprovable link invisible.
                    match conn.transport_of(&pid) {
                        Some(t) => ports.identity.respond_to_identity_challenge(&t, &v).await,
                        None => log.say(&format!(
                            "l2: identity challenge received for {pid} but that link has no transport; not answered"
                        )),
                    }
                }
                // #30: received possession-sig from peer after our challenge.
                // Verify, upgrade binding to Proven so capability gates pass.
                // Needed by the dispatch-only Core profile, not just mesh.
                Some("identity-expose") => {
                    log.debug(&format!("identity-expose received on {pid}"));
                    // One proof per link is recorded at a time. A repeat (the
                    // peer answers every re-sent challenge) is not checked
                    // again: the one being recorded decides.
                    if exposing.contains(&pid) {
                        log.debug(&format!(
                            "  identity-expose on {pid} not checked again: its proof is being recorded"
                        ));
                        continue;
                    }
                    // The check is on the loop and writes nothing. The
                    // provisional identity record (a tmp write, an fsync and
                    // a rename) and the first-identity pin are durable
                    // writes: off the loop, in order (StoreLane). The link is
                    // marked proven, and a held ChannelReady released, only
                    // when the write is done (the store-lane stretch).
                    if let Some(cert) =
                        ports.identity.verify_identity_expose(&conn, &pid, &v, &identity_nonces)
                    {
                        let nonce = identity_nonces.get(&pid).map(|(n, _, _)| *n);
                        let petname = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                        exposing.insert(pid.clone());
                        let (identity, pid) = (ports.identity.clone(), pid.clone());
                        store_lane.write(move || {
                            let record = identity.record_exposed_identity(&pid, &petname, &cert);
                            StoreDone::IdentityExposed { pid, nonce, cert, petname, record }
                        });
                    }
                }
                Some("worker-ports") => {
                    let pid = v["for"].as_str().unwrap_or_default();
                    log.trace(&format!(
                        "[T:CLI] worker-ports handler: looking up key={pid}"
                    ));
                    if let Some(tx) = conn.worker_port_tx.remove(pid) {
                        log.trace(&format!("[T:CLI] worker-ports handler: FOUND key={pid}"));
                        let ports: Vec<u16> = v["ports"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|p| p.as_u64().map(|x| x as u16))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let _ = tx.send(ports);
                    }
                }
                // WireGuard key announcement. Symmetric: whoever hears one
                // configures that peer and answers with its own if it has not
                // already, so two messages converge and neither end waits for
                // the other to move first. This rides the control channel
                // because an out-of-band QUIC stream races with tunlion's own
                // stream acceptor: the first version opened one and both ends
                // hung after creating their interface.
                Some("wg-key") => {
                    let enabled = host
                        .settings_get_str("wireguard")
                        .map(|x| x == "on" || x == "true")
                        .unwrap_or(false);
                    if enabled && ports.daemon.wg_usable() {
                        let peer_pub = v["pubkey"].as_str().unwrap_or_default().to_string();
                        let peer_port = v["port"].as_u64().unwrap_or(0) as u16;
                        let underlay = conn.transport_of(&pid).and_then(|t| t.remote_addr());
                        let peer_overlay = match l3.as_ref() {
                            Some(l) => l.peer_overlay_of(&pid).await,
                            None => None,
                        };
                        let ours = l3
                            .as_ref()
                            .and_then(|l| l.my_addr())
                            .map(|a| a.to_string())
                            .unwrap_or_default();
                        match (underlay, peer_overlay) {
                            (Some(sa), Some(po)) if !peer_pub.is_empty() && peer_port != 0 => {
                                match ports.daemon.wg_local_offer() {
                                    Ok((our_pub, our_port)) => {
                                        // The peer's real endpoint and port are
                                        // no longer needed: WireGuard talks to a
                                        // loopback stand-in and tunlion carries
                                        // the frames, so NAT never sees a
                                        // WireGuard packet.
                                        if let Err(e) = ports.daemon.wg_adopt_peer(
                                            &peer_pub,
                                            &po.to_string(),
                                            &ours,
                                            1380,
                                            sa.ip(),
                                            peer_port,
                                        )
                                        .await
                                        {
                                            log.debug(&format!("  wg: could not adopt peer ({e})"));
                                        } else {
                                            log.say(&format!(
                                                "  {} WireGuard tunnel to {}",
                                                log.paint(Tone::Ok, log.glyph_ok()),
                                                conn.link(&pid)
                                                    .map(|l| l.shown())
                                                    .unwrap_or_default()
                                            ));
                                        }
                                        // Answer once, so the other end can
                                        // adopt us too. claim_attempt makes this
                                        // idempotent across repeats.
                                        if ports.daemon.wg_claim_attempt(&po.to_string()) {
                                            if let Some(t) = conn.transport_of(&pid) {
                                                let _ = t
                                                    .send_control(&json!({
                                                        "type": "wg-key",
                                                        "pubkey": our_pub,
                                                        "port": our_port,
                                                    }))
                                                    .await;
                                            }
                                        }
                                    }
                                    Err(e) => log.debug(&format!("  wg: no local interface ({e})")),
                                }
                            }
                            _ => log.debug(
                                "  wg: key announcement ignored (no direct endpoint or overlay address yet)",
                            ),
                        }
                    }
                }
                // Certificate renewal. Expiry is the only bound this system has,
                // so renewal is also how removal works: an owner that stops
                // renewing evicts a device without needing to reach it.
                Some("identity-cert-renew-request") => {
                    // OWNER SIDE. Only a requester proven on this link: the
                    // certificate is re-signed for the key the link proved.
                    if let Some(link) = conn.link(&pid) {
                        let proven = (link.identity_binding == cap::BindingStrength::Proven)
                            .then_some(link.identity_device_pub)
                            .flatten();
                        match proven {
                            None => {
                                log.debug("  cert renewal refused: requester is not identity-proven on this link");
                                if let Some(t) = conn.transport_of(&pid) {
                                    let _ = t
                                        .send_control(&json!({"type": "identity-cert-renew-error"}))
                                        .await;
                                }
                            }
                            // The decision and the upsert of the renewed
                            // certificate are store reads and a locked
                            // read-modify-write of devices.json with an
                            // fsync: off the loop, in order (StoreLane). The
                            // answer goes out when the write is done (the
                            // store-lane stretch), never before it. One
                            // renewal in flight per device key: a repeat
                            // request is answered by the queued one.
                            Some(device_pub) => {
                                if cert_renewing.insert(device_pub) {
                                    let (identity, pid) = (ports.identity.clone(), pid.clone());
                                    store_lane.write(move || StoreDone::CertRenewed {
                                        outcome: identity.renew_device_cert(&device_pub),
                                        pid,
                                        device_pub,
                                    });
                                }
                            }
                        }
                    }
                }
                Some("identity-cert-renew-ack") => {
                    // REQUESTING SIDE. Adopting writes this device's
                    // certificate record (a durable write): off the loop, in
                    // order (StoreLane). Nothing on the loop waits for it.
                    let (identity, v) = (ports.identity.clone(), v.clone());
                    store_lane.write(move || {
                        identity.adopt_renewed_cert(&v);
                        StoreDone::CertAdopted
                    });
                }
                Some("identity-cert-renew-error") => {
                    // Deliberately quiet and deliberately not fatal. A refusal
                    // may mean "removed", but it may equally mean the peer we
                    // asked is not a primary. Falling out at expiry is the
                    // correct failure direction either way, so we simply keep
                    // the certificate we have and ask again on the next link.
                    log.debug("  peer declined to renew our certificate");
                }
                // Auth key enrollment (challenge/response flow)
                Some("identity-auth-key-enroll-request") => {
                    ports
                        .identity
                        .respond_to_auth_key_enroll_request(&mut conn, pid.clone(), v.clone())
                        .await;
                }
                Some("identity-auth-key-enroll-response") => {
                    // Daemon receives the enrollment response with possession proofs.
                    // Must have a pending challenge nonce for this peer.
                    ports
                        .identity
                        .handle_auth_key_enroll_response(&mut conn, pid.clone(), v.clone())
                        .await;
                    // A successful join adds a reconnect secret. Refresh the
                    // daemon's live channel set immediately; waiting for restart
                    // would make the persisted ceiling correct but unreachable.
                    devices = host.devices_load();
                    // Keep the enrollment channel if we hold it (the arm-gate
                    // owns adding and dropping it) and put the meeting points
                    // first, inside the server's channel cap. This rebuild is
                    // what the next sync carries, so an owner at the cap must
                    // not lose enrollment by enrolling one more device.
                    let enroll = host
                        .user_key()
                        .map(|uk| ports.identity.enroll_channel(&uk.public_key_bytes()))
                        .filter(|ek| sess.channels.contains(ek));
                    sess.channels = crate::session::subscription_order(
                        enroll,
                        ports.identity.fleet_channel(),
                        devices.iter().map(|(_, secret)| host.channel_of(secret)),
                    );
                    sess.invalidate();
                }
                Some("depart") => {
                    // Advisory goodbye: a joined device asks to free its slot NOW.
                    // Verify possession of the claimed device_pub, then mark the
                    // record lapsed immediately. Never load-bearing: if this
                    // message never arrives, the offline budget lapses it anyway.
                    let dpub_hex = v["device_pub"].as_str().unwrap_or_default();
                    let msg = v["msg"].as_str().unwrap_or_default();
                    let sig_hex = v["sig"].as_str().unwrap_or_default();
                    if let (Ok(dpub), Ok(sig)) = (hex::decode(dpub_hex), hex::decode(sig_hex)) {
                        if let (Ok(dpub_arr), Ok(sig_arr)) = (
                            dpub.as_slice().try_into().map(|a: &[u8; 32]| *a),
                            sig.as_slice().try_into().map(|a: &[u8; 64]| *a),
                        ) {
                            // The message must be EXACTLY the depart text for
                            // this key (rebuilt here, never trusted from the
                            // wire); a valid signature over anything else is a
                            // different statement and must not lapse the device.
                            if let Err(why) = ports.identity.verify_depart(&dpub_arr, msg, &sig_arr)
                            {
                                log.say(&format!(
                                    "{} refused a depart request from {pid}: {why}",
                                    log.paint(Tone::Warn, "!")
                                ));
                            } else {
                                // A locked read-modify-write of devices.json
                                // with an fsync: off the loop, in order
                                // (StoreLane). The ack goes out when it is
                                // done, as before.
                                let (store, pid) = (ports.store.clone(), pid.clone());
                                store_lane.write(move || StoreDone::Departed {
                                    name: store.mark_lapsed_now(&dpub_arr),
                                    pid,
                                });
                            }
                        }
                    }
                }
                // Owner-signed mesh roster push (v1, display-only). Verify
                // against the owner key held in OUR device certificate (the
                // issuer), accept only a newer (epoch, valid_until), store for
                // `devices` to render. The roster NEVER feeds an authorization
                // decision, so a failed receipt (bad sig / wrong owner / replay /
                // expired) is a silent no-op, logged at debug only.
                // Owner-signed grants about THIS device (fleet trust). Judged by
                // filament_cap::fleet_grants::judge_grant_set: the owner key we
                // already hold, our own device key as target, unexpired, newer
                // than what we hold. Kept apart from the capability store.
                // This device's local fleet.owner_grants decides what applies:
                // `off` refuses the set outright; nothing in the message can
                // change that setting.
                Some("fleet-grants") => {
                    if let Some(cert) = ports.identity.local_device_cert() {
                        match ports.identity.verify_and_store_fleet_grants(
                            &v,
                            &cert.user_pub,
                            &cert.device_pub,
                            identity::now_secs(),
                        ) {
                            Ok(j) => {
                                log.debug(&format!(
                                    "fleet-grants: epoch {} from {pid}: {j:?}",
                                    v["epoch"].as_u64().unwrap_or(0)
                                ));
                                // The set is kept whole (its signature covers it);
                                // entries the local fleet.owner_grants does not
                                // allow are ignored at every use. Say which.
                                let policy = conn.host.fleet_owner_grant_policy();
                                let mut ignored: Vec<String> = v["grants"]
                                    .as_array()
                                    .into_iter()
                                    .flatten()
                                    .filter_map(|g| g["cap"].as_str())
                                    .filter(|c| !policy.applies(c))
                                    .map(str::to_string)
                                    .collect();
                                ignored.sort();
                                ignored.dedup();
                                if j == filament_cap::fleet_grants::GrantSetJudgement::Accept && !ignored.is_empty() {
                                    log.debug(&format!(
                                        "fleet-grants: not applied: {} (fleet.owner_grants={})",
                                        ignored.join(", "),
                                        policy.as_str()
                                    ));
                                }
                            }
                            Err(e) => log.debug(&format!("fleet-grants: rejected: {e}")),
                        }
                    }
                }
                Some("roster") => {
                    // A newer roster is stored (a tmp write, an fsync and a
                    // rename) before it counts: off the loop, in order
                    // (StoreLane). What it means for the loop is applied when
                    // the write is done.
                    if let Some(cert) = ports.identity.local_device_cert() {
                        let (identity, v, now) =
                            (ports.identity.clone(), v.clone(), identity::now_secs());
                        store_lane.write(move || StoreDone::RosterStored {
                            epoch: v["epoch"].as_u64().unwrap_or(0),
                            result: identity
                                .verify_and_store_roster(&v, &cert.user_pub, now)
                                .map_err(|e| e.to_string()),
                        });
                    }
                }
                _ if !conn.links.contains_key(&pid) => {}
                // A peer whose pair-proof FAILED here (forgotten, or never
                // paired) and that has proven no other identity since: refuse
                // every shell-class open with that fact, ahead of the serving
                // and capability arms below. Those would answer "serving is off"
                // or "no grant", and either sends the user to a fix that cannot
                // apply to a device this machine does not know.
                Some(
                    ty @ ("exec-open" | "pty-open" | "l2-open" | "mount-open" | "ssh-sign-request"
                    | "shell-bootstrap"),
                ) if unrecognized_pids.contains(&pid)
                    && conn.link(&pid).is_some_and(|l| l.verified_name.is_none()) =>
                {
                    log.say(&format!(
                        "l2: {ty} refused: the peer is not a device recognized here"
                    ));
                    if let Some(t) = conn.transport_of(&pid) {
                        let refusal =
                            crate::refusal::Refusal::new(crate::refusal::Code::Unrecognized, None);
                        if ty == "shell-bootstrap" {
                            let mut f = json!({
                                "type": "shell-bootstrap-deny",
                                "reason": refusal.reason,
                            });
                            refusal.annotate(&mut f);
                            let _ = t.send_control(&f).await;
                        } else if let Some(sid) = v["sid"].as_u64() {
                            let mut f =
                                json!({ "type": "l2-close", "sid": sid, "err": refusal.reason });
                            refusal.annotate(&mut f);
                            let _ = t.send_control(&f).await;
                        }
                    }
                    continue;
                }
                // Warm-reuse liveness: the acceptor confirmed a stream WE initiated
                // (a warm `open`) is connected end to end. Route it to the mux so
                // verify_first_frame passes even for a client-speaks-first service
                // (HTTP, DB clients) that sends no bytes until we do, instead of the
                // verify window expiring and a HEALTHY link being dropped as a zombie
                // (which made every warm `forward` fall to a cold link). See
                // l2::Mux::on_open_ack.
                // NOT gated on `l2_enabled`, for the reason spelled out on the
                // `l2-close` arm just below: `l2_enabled` answers "will I ACCEPT
                // inbound opens", and an ack is the peer ANSWERING an open WE sent.
                // The gate was applied here anyway, so on a delegate daemon (L2 off
                // unless it serves shells) a warm `forward` to a client-speaks-first
                // service never heard its ack, the verify window expired, and a
                // healthy link was dropped as a zombie and replaced by a cold one.
                // Same defect as the `l2-close` guard in handle_forward_open, one
                // arm away; the mux only acts on an ack for a sid it opened.
                // `reach` liveness: answer a peer's ping on this link, and wake
                // our own waiting probe when its pong comes back. Not gated on
                // L2: it opens nothing and only proves this end is here.
                Some("reach-ping") => {
                    if let Some(t) = conn.transport_of(&pid) {
                        log.debug(&format!(
                            "reach-pong start pid={pid} incoming={event_source:?} outgoing={:?}",
                            t.source_id(),
                        ));
                        let result = t.send_control(&crate::daemon_ctl::liveness_pong(&v)).await;
                        log.debug(&format!("reach-pong sent pid={pid} result={result:?}"));
                    } else {
                        log.debug(&format!("reach-pong not sent pid={pid}: no current transport"));
                    }
                }
                Some("reach-pong") => {
                    // Only THIS loop's registry, bound to the link the pong
                    // actually arrived on and the peer that link names. A pong
                    // on another engine's link cannot complete this probe.
                    ports.daemon.reach_pong(&conn, &pid, &v).await;
                }
                Some("l2-open-ack") => {
                    if let Some(sid) = l2::wire_sid(&v) {
                        if let Some(mux) = l2_muxes.get(&pid) {
                            mux.on_open_ack(sid).await;
                        }
                    }
                }
                // L2 (ssh/TCP tunnel) acceptor. Opt-in (TUNLION_L2=1). The
                // capability gate is the proof-verified `trusted` flag on this
                // link (placeholder for L1-a caps); localhost-only is enforced in
                // accept_control. A non-trusted or non-loopback open is refused.
                // `l2_enabled` answers "will I ACCEPT inbound stream opens", which
                // is the right gate for `l2-open` and the WRONG one for
                // `l2-close`. A close is the peer answering a stream WE opened, and
                // a node that accepts no inbound opens still opens outbound ones.
                // Gating both on it meant a refusal ("shell capability not
                // granted") was silently discarded by the very client that asked,
                // which then waited out its 2500ms verify window, declared the link
                // a zombie, and fell through to a 45s cold establish that reported
                // "can't reach". The answer had arrived in milliseconds.
                // `l2-open` stays gated; the body already no-ops the authorization
                // check for a close.
                Some("l2-close") | Some("l2-open")
                    if l2_enabled || v["type"].as_str() == Some("l2-close") =>
                {
                    // A warm exec's refusal/expiry arrives as `l2-close` for
                    // its sid. Hand the FULL frame to the initiator waiter
                    // BEFORE `on_close` retires the stream, so the CLI can
                    // render the same code/as/reinvite remedy a cold exec does
                    // instead of only the bare reason. Data frames are separate,
                    // and a warmer with no waiter ignores this.
                    if v["type"].as_str() == Some("l2-close") {
                        if let (Some(mux), Some(sid)) =
                            (l2_muxes.get(&pid), l2::wire_sid(&v))
                        {
                            mux.on_exec_initiator_frame(sid, v.clone()).await;
                        }
                    }
                    if let Some(task) = crate::recv::servers::open_forward(
                        &ports,
                        host.as_ref(),
                        &mut conn,
                        pid.clone(),
                        &v,
                        &shell_policy,
                        &mut l2_muxes,
                        l2_enabled,
                        &mut parked_opens,
                    )
                    .await
                    {
                        cleanup.tasks.push(task);
                    }
                }
                // Seamless-shell bootstrap (acceptor). Opt-in (TUNLION_L2=1).
                // DENY-BY-DEFAULT: install the initiator's managed pubkey ONLY
                // when the link is proof-verified (`trusted`) AND the proven
                // device holds the NEW `shell` capability, distinct from
                // `transfer`, so pairing for file transfer never yields a shell.
                // The write happens only here (over the authenticated channel)
                // into a clearly-marked, removable authorized_keys block.
                // Warm-bootstrap (INITIATOR side): the peer answered a
                // `shell-bootstrap` we relayed over its warm link for a `tunlion
                // ssh`. Complete the stashed reply socket(s) for this pid; the
                // client then pins these host keys and skips the cold establish.
                #[cfg(unix)]
                Some("shell-bootstrap-ack") => {
                    let reply = json!({
                        "ok": true,
                        "hostkeys": v["hostkeys"].clone(),
                        "user": v["user"].clone(),
                        "sshd": v["sshd"].clone(),
                    });
                    ports
                        .daemon
                        .complete_warm_bootstrap(&conn, &pid, &reply)
                        .await;
                }
                #[cfg(unix)]
                Some("shell-bootstrap-deny") => {
                    let reply = json!({
                        "ok": false,
                        "err": v["reason"].as_str().unwrap_or("shell bootstrap denied"),
                    });
                    ports
                        .daemon
                        .complete_warm_bootstrap(&conn, &pid, &reply)
                        .await;
                }
                // #268: an `l2-open` arriving while L2 is OFF used to fall
                // through and be IGNORED. The initiator has already committed a
                // client to that stream, so it waits for an answer that is never
                // coming: measured cross-machine, curl hung for its full 25s
                // timeout while tunlion printed nothing at either end.
                //
                // `shell-bootstrap` directly below already refuses explicitly in
                // this exact state. The tunnel open, which is the more common
                // path (`forward`, `netcat`, ssh), did not, so the two disagreed
                // about whether "off" is something you say or something you
                // silently do.
                //
                // `on_close` turns this into OpenOutcome::Refused with the reason
                // (#206), so the client gets a clean, immediate, explained close
                // instead of a hang.
                Some("l2-open") if !l2_enabled => {
                    if let (Some(t), Some(sid)) = (conn.transport_of(&pid), l2::wire_sid(&v)) {
                        let refusal =
                            serving_off_refusal(&conn, &pid, crate::refusal::Code::TunnelOff);
                        let _ = t.send_control(&refusal.close_frame(sid)).await;
                    }
                    continue;
                }
                // NOTE: keep this arm ABOVE the `#[cfg(unix)]` comment block
                // below. That attribute belongs to `shell-bootstrap`, and an
                // outer attribute binds to the NEXT arm regardless of any
                // comments in between: inserting here originally compiled this
                // refusal out on Windows AND silently made the shell-bootstrap
                // deny unconditional there. Found in review, not by the compiler,
                // because both outcomes still build.
                // Shell serving is OFF here. Without this arm the message falls
                // through the match and the acceptor says NOTHING, so the caller
                // can only time out: `tunlion shell X --ssh` burned its full
                // bootstrap deadline and then guessed, while plain
                // `tunlion shell X` printed the reason immediately. The refusal
                // exists; only this path failed to send it. Measured across three
                // machines, not inferred.
                #[cfg(unix)]
                Some("shell-bootstrap") if !l2_enabled => {
                    if let Some(t) = conn.transport_of(&pid) {
                        let refusal =
                            serving_off_refusal(&conn, &pid, crate::refusal::Code::ShellOff);
                        let mut f = json!({
                            "type": "shell-bootstrap-deny",
                            "reason": refusal.reason,
                        });
                        refusal.annotate(&mut f);
                        let _ = t.send_control(&f).await;
                    }
                    continue;
                }
                #[cfg(feature = "ssh-bootstrap")]
                Some("shell-bootstrap") if l2_enabled => {
                    let Some(t) = conn.transport_of(&pid) else {
                        crate::conn::dropped_no_transport(log.as_ref(), &pid, "shell-bootstrap");
                        continue;
                    };
                    // #30 GAP 2 (shell): honor the pending_proven hold. If a
                    // possession-sig challenge is still in flight for this peer
                    // and the binding is not yet Proven, do NOT refuse on
                    // Inferred: the identity-expose that flips us to Proven is a
                    // SEPARATE event this single-consumer loop must process, so
                    // blocking inline would deadlock. Re-inject the bootstrap
                    // shortly and let the loop drain. The hold entry clears on
                    // Proven OR at the 3s deadline, so this self-terminates and
                    // the re-injected bootstrap is then decided for real.
                    if host.cap_authoritative() {
                        let challenge_in_flight =
                            st.pending_proven.lock().unwrap().contains_key(&pid);
                        let proven = conn
                            .link(&pid)
                            .map(|l| l.identity_binding == cap::BindingStrength::Proven)
                            .unwrap_or(false);
                        if challenge_in_flight && !proven {
                            let rtx = tx.clone();
                            let rpid = pid.clone();
                            let rv = v.clone();
                            let rsource = event_source;
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                let _ = rtx.send(
                                    DeferredControl { value: rv, source: rsource }
                                        .into_event(&rpid),
                                );
                            });
                            continue;
                        }
                    }
                    // Bootstrap asks the same core gate as exec, PTY and the
                    // certificate signer, including authenticated legacy pairs.
                    let (dev, inputs) = crate::shell_gate::gather_shell_gate_inputs(
                        &mut conn, &pid, &shell_policy, cap::CAP_SHELL,
                    );
                    let granted = match crate::shell_gate::ssh_gate_decision(&inputs, host.as_ref()) {
                        Ok(()) => cap::GateDecision::Allow,
                        Err(cap_reason) => cap::GateDecision::Deny { cap_reason },
                    };
                    if !granted.allowed() {
                        let who = dev.as_deref().unwrap_or("<unverified>");
                        log.say(&format!(
                            "l2: shell bootstrap refused: {who}: {}",
                            granted.deny_reason("no shell cap / untrusted")
                        ));
                        host.enqueue_request_if_requestable(who, "shell");
                        let cap_reason = granted.deny_reason("");
                        let peer_dev = conn.link(&pid).and_then(|l| l.identity_device_pub);
                        let refusal = crate::refusal::Refusal::from_shell_gate(
                            host.cert_forgotten_for(peer_dev.as_ref()),
                            host.cert_revoked_for(peer_dev.as_ref()),
                            dev.as_deref()
                                .map(|n| host.device_capability_denied(n, "shell"))
                                .unwrap_or(false),
                            (!cap_reason.is_empty()).then_some(cap_reason),
                            dev.clone(),
                        );
                        let mut f = json!({
                            "type": "shell-bootstrap-deny",
                            "reason": refusal.reason,
                        });
                        refusal.annotate(&mut f);
                        let _ = t.send_control(&f).await;
                        continue;
                    }
                    let device = dev.unwrap();
                    // CERT MODE: `shell --ssh` with the local CA authenticates with
                    // a short-lived certificate, so the requesting side asks for
                    // HOST KEYS ONLY and nothing is written to authorized_keys. The
                    // capability gate above is unchanged (a cert request is still a
                    // shell-class request); only the permanent key install is
                    // skipped. Absent flag = the historical install path, so older
                    // initiators keep working byte-for-byte.
                    let cert_only = v.get("cert").and_then(|c| c.as_bool()).unwrap_or(false);
                    let pubkey = v["pubkey"].as_str().unwrap_or_default().to_string();
                    // M-3 (authorized_keys injection): a single, well-formed key
                    // line ONLY. validate_pubkey rejects interior newlines / CR /
                    // control chars and multi-line payloads, so a trusted+shell
                    // peer can't inject extra authorized_keys lines. Enforced here
                    // AND again inside install_authorized_key (defense in depth).
                    if cert_only {
                        let hostkeys = host.ssh_host_pubkeys();
                        let login = host.serving_user().unwrap_or_else(|| "root".into());
                        let ssh_port = v["ssh_port"]
                            .as_u64()
                            .and_then(|n| u16::try_from(n).ok())
                            .unwrap_or(22);
                        let sshd = sshd_listening(ssh_port).await;
                        log.say(&format!(
                            "l2: shell (cert) granted to '{device}', no key installed"
                        ));
                        let _ = t
                            .send_control(&json!({
                                "type": "shell-bootstrap-ack",
                                "hostkeys": hostkeys,
                                "user": login,
                                "sshd": sshd,
                                "ssh_port": ssh_port,
                                "cert": true
                            }))
                            .await;
                        continue;
                    }
                    let pubkey = match authkeys_managed::validate_pubkey(&pubkey) {
                        Ok(k) => k,
                        Err(e) => {
                            log.say(&format!(
                                "l2: shell bootstrap refused: malformed pubkey from '{device}': {e}"
                            ));
                            let _ = t
                                .send_control(&json!({
                                    "type": "shell-bootstrap-deny",
                                    "reason": "malformed pubkey"
                                }))
                                .await;
                            continue;
                        }
                    };
                    match host.install_authorized_key(&device, &pubkey) {
                        Ok(()) => {
                            let hostkeys = host.ssh_host_pubkeys();
                            let login = host.serving_user().unwrap_or_else(|| "root".into());
                            // Tell the initiator whether an sshd is actually
                            // listening on the port `tunlion shell --ssh` will dial here,
                            // so it can fail fast with a clear message instead of
                            // spawning ssh into a refused/black-holed connection.
                            let ssh_port = v["ssh_port"]
                                .as_u64()
                                .and_then(|n| u16::try_from(n).ok())
                                .unwrap_or(22);
                            let sshd = sshd_listening(ssh_port).await;
                            log.say(&format!(
                                "l2: shell granted to '{device}', installed managed key (tunlion-managed block)"
                            ));
                            let _ = t
                                .send_control(&json!({
                                    "type": "shell-bootstrap-ack",
                                    "hostkeys": hostkeys,
                                    "user": login,
                                    "sshd": sshd,
                                    "ssh_port": ssh_port
                                }))
                                .await;
                        }
                        Err(e) => {
                            log.say(&format!(
                                "l2: shell bootstrap install failed for '{device}': {e}"
                            ));
                            let _ = t
                                .send_control(&json!({
                                    "type": "shell-bootstrap-deny",
                                    "reason": "install failed"
                                }))
                                .await;
                        }
                    }
                }
                #[cfg(not(feature = "ssh-bootstrap"))]
                Some("shell-bootstrap") if l2_enabled => {
                    if let Some(t) = conn.transport_of(&pid) {
                        let _ = t
                            .send_control(&json!({
                                "type": "shell-bootstrap-deny",
                                "reason": "ssh bootstrap is not available in this build",
                            }))
                            .await;
                    }
                    continue;
                }
                // web-shell (browser terminal): spawn a login shell in a PTY and
                // bridge it to a sid stream. Same deny-by-default gate as
                // shell-bootstrap, a PTY is a superset of ssh-key access, so it
                // reuses the `shell` cap / --shell policy and requires `trusted`.
                Some("pty-open") => {
                    crate::recv::servers::shell::open_pty(
                        &ports,
                        &mut conn,
                        pid.clone(),
                        &v,
                        &shell_policy,
                        &shell_user,
                        &mut l2_muxes,
                        &mut pty_bindings,
                        l2_enabled,
                        &mut parked_opens,
                    )
                    .await;
                }
                // Warm exec, INITIATOR side: the daemon opened an exec over an
                // existing link from a sibling CLI process. Route the answers
                // back by sid to the mux's per-stream waiter, exactly as data
                // frames route to their pipes. A frame for no in-flight warm
                // exec is dropped, never mistaken for a served session's.
                Some("exec-open-ack") | Some("exec-close") | Some("exec-alive-ack") => {
                    if let (Some(mux), Some(sid)) = (l2_muxes.get(&pid), l2::wire_sid(&v)) {
                        mux.on_exec_initiator_frame(sid, v.clone()).await;
                    }
                    continue;
                }
                // `link-revoked` names no sid. Tell every in-flight warm exec on
                // THIS link, so each fails loudly instead of waiting for an exit
                // status that will never arrive. Other consumers (send, a served
                // session) keep their existing handling.
                Some("link-revoked") => {
                    // Recorded where every warm exec on this link reads it, and
                    // only then acknowledged (see `answer_link_revoked`).
                    let answer = l2::mux::answer_link_revoked(
                        l2_muxes.get(&pid),
                        conn.reply_transports(&pid, event_source),
                        &v,
                    )
                    .await;
                    log.debug(&format!(
                        "link-revoked from {pid}: {} (nonce {})",
                        answer.describe(),
                        v["nonce"].as_str().unwrap_or("none")
                    ));
                    continue;
                }
                // Remote command execution: parse, shell-gate, direct-spawn
                // and serve. The module sends its own ack/close/refusal
                // replies; the arm only resolves the transport and the mux.
                // The initiator of a served exec: still there (`exec-alive`),
                // or forwarding its user's Ctrl-C (`exec-signal`). Routed only
                // through THIS peer's mux, by sid, so it can reach nothing but
                // a session this same peer opened.
                Some("exec-alive") | Some("exec-signal") | Some("exec-credit") => {
                    // Output grants ride `exec-credit` and every heartbeat;
                    // they feed the served session's output pumps directly.
                    if let (Some(mux), Some(sid)) = (l2_muxes.get(&pid), l2::wire_sid(&v)) {
                        mux.on_exec_credit(sid, &v).await;
                    }
                    if let (Some(mux), Some(sid), Some(msg)) = (
                        l2_muxes.get(&pid),
                        l2::wire_sid(&v),
                        crate::l2::mux::ExecCtl::from_frame(&v),
                    ) {
                        // Answer a heartbeat on the link it came in on: the
                        // initiator holds the session to these answers, so a
                        // daemon killed outright is noticed within seconds
                        // instead of when the transport finally times out.
                        let live = mux.exec_control(sid, msg).await;
                        if live && msg == crate::l2::mux::ExecCtl::Alive {
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&json!({ "type": "exec-alive-ack", "sid": sid }))
                                    .await;
                            }
                        }
                    }
                    continue;
                }
                Some("exec-open") => {
                    ports
                        .servers
                        .open_exec(
                            &mut conn,
                            pid.clone(),
                            &v,
                            &shell_policy,
                            &shell_user,
                            &mut l2_muxes,
                            l2_enabled,
                            &mut parked_opens,
                        )
                        .await;
                    continue;
                }
                // Directory sync: admission (bounds + transfer gate) is the
                // peerloop endpoint; the CLI still parks a deny and serves the
                // stateful protocol. Not gated on l2_enabled: it is a transfer,
                // admitted by the same capability a file-offer from this peer
                // would be, and parked on an unproven-identity deny like the
                // shell-class opens.
                Some("sync-open") => {
                    if stop.is_cancelled() {
                        continue;
                    }
                    if conn.transport_of(&pid).is_none() {
                        crate::conn::dropped_no_transport(log.as_ref(), &pid, "sync-open");
                        continue;
                    }
                    if let Some((sid, task)) = crate::recv::servers::dispatch_open_sync(
                        &ports,
                        host.as_ref(),
                        &mut conn,
                        &pid,
                        &v,
                        &mut l2_muxes,
                        &dir,
                        &mut parked_opens,
                    )
                    .await
                    {
                        sync_tasks
                            .track_sync_task(pid.clone(), sid, task, log.as_ref())
                            .await;
                    }
                    continue;
                }
                Some("ssh-sign-request") if !l2_enabled => {
                    if let (Some(t), Some(sid)) = (conn.transport_of(&pid), v["sid"].as_u64()) {
                        let _ = t
                            .send_control(&json!({
                                "type": "l2-close",
                                "sid": sid,
                                "err": crate::refusal::SHELL_OFF_REASON,
                            }))
                            .await;
                    }
                    continue;
                }
                // SSH certificate signing: parse, shell-gate (third path),
                // clamp, sign, reply. Pure control round trip (no stream);
                // the handler sends its own cert/refusal replies.
                Some("ssh-sign-request") => {
                    let Some(t) = conn.transport_of(&pid) else {
                        crate::conn::dropped_no_transport(log.as_ref(), &pid, "ssh-sign-request");
                        continue;
                    };
                    ports
                        .servers
                        .ssh_sign(&mut conn, &pid, t, &v, &shell_policy, &mut parked_opens)
                        .await;
                    continue;
                }
                // `mount-open` is an OPEN, not a capability question. It must
                // be answered even when the L2 acceptor is off; otherwise the
                // initiator waits for a close that never arrives. This arm is
                // deliberately not gated on `l2_enabled`.
                Some("mount-open") if !l2_enabled => {
                    refuse_unserved_open(
                        &conn,
                        &pid,
                        &v,
                        "mount serving is off in this core profile",
                    )
                    .await;
                    continue;
                }
                #[cfg(not(feature = "mount-server"))]
                Some("mount-open") => {
                    // The frame vocabulary stays in the common receive loop,
                    // but a reduced build has no mount endpoint to admit it.
                    refuse_unserved_open(
                        &conn,
                        &pid,
                        &v,
                        "mount server is not available in this build",
                    )
                    .await;
                    continue;
                }
                #[cfg(feature = "mount-server")]
                Some("mount-open") if l2_enabled => {
                    // The endpoint returns the serving task so a future driver
                    // can join it; binding and dropping it here is today's
                    // detached behaviour, unchanged.
                    if let Some(task) = crate::mount::handle_mount_open(
                        &mut conn,
                        &pid,
                        &v,
                        &mut l2_muxes,
                        &ports.daemon.fleet_share_root(),
                    )
                    .await
                    {
                        cleanup.tasks.push(task);
                    }
                    continue;
                }
                Some("pty-resize") if l2_enabled => {
                    let Some(sid) = l2::wire_sid(&v) else {
                        continue;
                    };
                    let cols = v["cols"].as_u64().unwrap_or(80) as u16;
                    let rows = v["rows"].as_u64().unwrap_or(24) as u16;
                    // #4: resize the persistent session bound to this sid (not a
                    // link-local serve_pty). Falls back to the mux resizer if the
                    // sid isn't a known session binding (defensive).
                    #[cfg(feature = "pty-server")]
                    crate::recv::servers::shell::pty_resize(
                        &ports,
                        &pid,
                        &v,
                        &mut l2_muxes,
                        &mut pty_bindings,
                    )
                    .await;
                }
                // #4: explicit end of a persistent PTY session (the ✕ / unmount).
                // Distinct from a bare channel drop, which only DETACHES. Kills the
                // shell and removes the session so a later open spawns fresh.
                Some("pty-close") if l2_enabled => {
                    #[cfg(feature = "pty-server")]
                    crate::recv::servers::shell::pty_close(
                        &ports,
                        &pid,
                        &v,
                        &l2_muxes,
                        &mut pty_bindings,
                    )
                    .await;
                }
                // Client confirmed the protocol version advertised in mount-open-ack.
                // The server is already running in that version; this control is
                // received and consumed here to prevent it from hitting the catch-all.
                Some("mount-cap-ack") if l2_enabled => {}
                Some("brb") => {
                    // C21: the peer announces a benign absence (mobile file
                    // picker suspends the tab). Hold the line that long.
                    let ttl = v["ttl"].as_u64().unwrap_or(120).min(300);
                    conn.rejoin.away =
                        Some((pid.clone(), Instant::now() + Duration::from_secs(ttl)));
                    let n = conn.link_presence(&pid, Presence::Away);
                    log.say(&conn.roster(
                        &pid,
                        "●",
                        Tone::Warn,
                        "away, choosing a file · holding the line",
                        &n,
                    ));
                }
                Some("back") => {
                    let was_away = conn.is_away(&pid);
                    conn.note_alive(&pid);
                    if was_away {
                        let n = conn.link_presence(&pid, Presence::Ready);
                        log.say(&conn.roster(&pid, log.glyph_ok(), Tone::Ok, "back", &n));
                    }
                }
                // C30 phase 3: a state ping proves the peer is alive, clear
                // any away-mark (the receiver side has no sender corrections).
                Some("state") => {
                    let was_away = conn.is_away(&pid);
                    conn.note_alive(&pid);
                    if was_away {
                        let n = conn.link_presence(&pid, Presence::Ready);
                        log.say(&conn.roster(&pid, log.glyph_ok(), Tone::Ok, "back", &n));
                    }
                }
                Some("pair-keep") => {
                    let sec = v["secret"].as_str().unwrap_or_default().to_string();
                    if sec.len() == 64 {
                        // A secret is remembered ONLY from the peer whose code
                        // ceremony confirmed on this receive: `--remember` means
                        // "remember the device I typed the code from", so the
                        // SPAKE2-bound peer is the only one it can name. Any other
                        // link (a room peer, a second candidate, a link whose DTLS
                        // the signaling server chose) is refused. And the secret
                        // always lands in a NEW record: a peer can never re-key
                        // an existing device by naming it.
                        let ceremony_peer = recv_code_path
                            && recv_pake_done
                            && conn.holds_code_authority(&pid).await;
                        let kept = match (&remember, ceremony_peer) {
                            (Some(name), true) => match ports.store.devices_store_remembered(name, &sec) {
                                Ok(stored) => {
                                    ports
                                        .env
                                        .remember_stored
                                        .store(true, std::sync::atomic::Ordering::Relaxed);
                                    log.say(&format!(
                                        "remembered this device as '{stored}', future sends auto-accept after proof"
                                    ));
                                    true
                                }
                                Err(e) => {
                                    log.say(
                                        &log.paint(Tone::Warn, &format!("  not remembered: {e}")),
                                    );
                                    false
                                }
                            },
                            (Some(_), false) => {
                                log.critical(&log.paint(
                                    Tone::Warn,
                                    "ignored a remember offer from a peer that is not this code's sender",
                                ));
                                false
                            }
                            (None, _) => {
                                log.say(
                                    "(sender offered to be remembered; re-run with --remember <name> to keep it)",
                                );
                                false
                            }
                        };
                        // C27: answer either way, a declined sender discards
                        // its half instead of waving at a dead meeting point.
                        if let Some(t) = conn.transport_of(&pid) {
                            t.send_control(&json!({ "type": "pair-keep-ack", "ok": kept }))
                                .await
                                .ok();
                        }
                    }
                }
                Some("pair-proof") => {
                    // The proof is matched against the store as it is NOW: a
                    // secret `devices forget` removed must stop proving at once,
                    // not at the next daemon start.
                    let gone = ports.daemon.prune_to_store(&mut devices);
                    if !gone.is_empty() {
                        revoked_secrets.extend(gone);
                        revocation_sweep_now = true;
                    }
                    let mac = v["mac"].as_str().unwrap_or_default();
                    let peer_uid = conn
                        .link(&pid)
                        .and_then(|l| l.uid.clone())
                        .unwrap_or_default();
                    let fps = match conn.link(&pid) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    let Some((my_fp, their_fp)) = fps else {
                        log.debug("pair-proof received before fingerprints known, ignoring");
                        continue;
                    };
                    // #9: pair secrets are symmetric, our own install holds
                    // every secret we do, so a same-host process could prove
                    // "pop2" and tunnel callers into the WRONG machine. Refuse.
                    let hit = if host.is_self_uid(&conn.my_uid, Some(peer_uid.as_str())) {
                        log.debug("pair-proof from our own install, refusing (self-connect)");
                        None
                    } else {
                        devices.iter().find(|(_, s)| {
                            proof_for(s, &peer_uid, &peer_uid, &conn.my_uid, &my_fp, &their_fp)
                                == mac
                        })
                    };
                    let ok = if let Some((n, secret)) = hit {
                        if let Some(l) = conn.link_mut(&pid) {
                            l.trusted = true;
                            l.verified_name = Some(n.clone());
                            l.expected_secret = Some((n.clone(), secret.clone()));
                            crate::identity::resolve_peer_identity(l);
                        }
                        // #39: identity just RESOLVED on the WebRTC/relay path — verified_name
                        // is set above and resolve_peer_identity populated device_pub. This is
                        // the resolution point for NON-direct links (ChannelReady fired before
                        // this); the direct path resolves at DirectReady adoption instead. Issue
                        // the possession challenge here so the link reaches Proven (fleet
                        // auto-trust is Proven-gated), authoritative only. The helper is
                        // idempotent — if DirectReady already challenged this pid the call is a
                        // no-op and does not clobber the in-flight nonce. The transport exists by
                        // construction (this handler was reached by a control message on it).
                        if host.cap_authoritative() {
                            let needs_proven = conn
                                .link(&pid)
                                .map(|l| {
                                    l.identity_device_pub.is_some()
                                        && l.identity_binding != cap::BindingStrength::Proven
                                })
                                .unwrap_or(false);
                            if needs_proven {
                                if let Some(t) = conn.transport_of(&pid) {
                                    ports
                                        .identity
                                        .issue_proven_challenge_and_hold(
                                            &conn,
                                            &pid,
                                            &t,
                                            &st.pending_proven,
                                            &mut identity_nonces,
                                        )
                                        .await;
                                    log.debug(&format!(
                                        "  identity challenge sent to {pid} at pair-proof (universal expose, WebRTC/relay path)"
                                    ));
                                    let hold_pending = st.pending_proven.clone();
                                    let hold_pid = pid.clone();
                                    tokio::spawn(async move {
                                        tokio::time::sleep(PROVEN_CHALLENGE_DEADLINE).await;
                                        hold_pending.lock().unwrap().remove(&hold_pid);
                                    });
                                }
                            }
                        }
                        log.say(&format!("identity verified: '{n}' (auto-accepting)"));
                        unrecognized_pids.remove(&pid);
                        true
                    } else {
                        // Remembered for the open guard above; links gone since
                        // are dropped from the set here so it cannot grow.
                        unrecognized_pids.retain(|p| conn.links.contains_key(p));
                        unrecognized_pids.insert(pid.clone());
                        // CRITICAL, a security verdict the user must see (-q too).
                        log.critical(&log.paint(
                            Tone::Warn,
                            "pair-proof FAILED verification, treating peer as untrusted",
                        ));
                        false
                    };
                    // C27: tell the prover the verdict, a rejected prover
                    // learns we never met and stops claiming acquaintance.
                    if let Some(t) = conn.transport_of(&pid) {
                        t.send_control(&json!({ "type": "pair-proof-ack", "ok": ok }))
                            .await
                            .ok();
                    }
                }
                Some("pair-intro") => {
                    // No authorization happens before the trusted/same-owner/
                    // not-introduced checks and the store write below. A raw
                    // payload name must never clear a revocation.
                    // C19/C20: only a fingerprint-verified known device may
                    // vouch new trust into this store. "Verified" means the
                    // link resolved to one of OUR records by its pair secret
                    // (`verified_name`), and that record was paired directly:
                    // a device that was itself introduced cannot introduce in
                    // turn, so a vouch is always one hop from a device the
                    // owner paired. The vouched secret always becomes a NEW
                    // record (suffixed on a name clash, refused if any record
                    // already holds that secret): a hub can never re-key an
                    // existing device and inherit its grants by naming it.
                    let trusted = conn.link(&pid).map(|l| l.trusted).unwrap_or(false);
                    let iname = v["name"].as_str().unwrap_or_default().to_string();
                    let isec = v["secret"].as_str().unwrap_or_default().to_string();
                    let hub = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                    let hub_record = conn.link(&pid).and_then(|l| l.verified_name.clone());
                    // And only from a device of THIS device's own owner: from
                    // someone else's device (or a plain pairing) an
                    // introduction would add a device nobody here agreed to.
                    let same_owner_hub = hub_record.as_deref().is_some_and(|h| {
                        let records: Vec<Value> = std::fs::read_to_string(ports.store.devices_path())
                            .ok()
                            .and_then(|raw| serde_json::from_str(&raw).ok())
                            .unwrap_or_default();
                        crate::consent::intro_hub_is_same_owner(&records, h, ports.identity.owner_pub_for_resources())
                    });
                    let may_vouch = trusted
                        && same_owner_hub
                        && hub_record
                            .as_deref()
                            .is_some_and(|h| !ports.store.device_was_introduced(h));
                    let stored = if may_vouch && isec.len() == 64 && !iname.is_empty() {
                        match ports
                            .store
                            .devices_store_new(&iname, &isec, hub_record.as_deref())
                        {
                            Ok(stored) => Some(stored),
                            Err(e) => {
                                log.say(&log.paint(
                                    Tone::Warn,
                                    &format!("  ignored pair-intro from {hub}: {e}"),
                                ));
                                None
                            }
                        }
                    } else {
                        if !may_vouch {
                            let why = if trusted && !same_owner_hub {
                                format!("  ignored an introduction from {hub}: it is not one of this device's owner's devices; pair with a code instead")
                            } else {
                                format!("  ignored pair-intro from unverified peer {hub}")
                            };
                            log.say(&log.paint(Tone::Warn, &why));
                        }
                        None
                    };
                    if let Some(iname) = stored {
                        // The vouch passed every authority check and the store
                        // write succeeded: re-authorize exactly this introduced
                        // identity. Other revoked secrets stay revoked.
                        conn.authorize_binding(&isec);
                        devices.push((iname.clone(), isec.clone()));
                        sess.channels.push(host.channel_of(&isec)); // C30
                        sess.touch();
                        sio.emit("subscribe", json!({ "channels": [host.channel_of(&isec)] }))
                            .await
                            .ok();
                        log.say(&format!(
                            "  {} introduced to '{}' by {}, now a known device",
                            log.paint(Tone::Ok, log.glyph_ok()),
                            iname,
                            hub
                        ));
                        // For identity layer, after introduction, generate nonce challenge to learn peer's identity (0x02 path)
                        // Challenge carries ONLY {nonce, receiver_device_pub} per correction A
                        // Receiver_device_pub is our own overlay key (always exists, not cert-or-zeros)
                        #[cfg(feature = "mesh")]
                        if let Ok(own_dpub) = host.overlay_pubkey() {
                            if let Some(t) = conn.transport_of(&pid) {
                                use ring::rand::{SecureRandom, SystemRandom};
                                let rng = SystemRandom::new();
                                let mut nonce = [0u8; 32];
                                let _ = rng.fill(&mut nonce);
                                // Store pending nonce for this peer, single-use, session-scoped, distinct per concurrent session
                                identity_nonces
                                    .insert(iname.clone(), (nonce, Instant::now(), own_dpub));
                                let challenge = json!({
                                    "type": "identity-nonce-challenge",
                                    "nonce": hex::encode(nonce),
                                    "receiver_device_pub": hex::encode(own_dpub)
                                });
                                let _ = t.send_control(&challenge).await;
                            }
                        }
                    }
                }
                #[cfg(feature = "mesh")]
                Some("identity-nonce-challenge") => {
                    // Received challenge as sender: peer wants to learn our identity, we must respond with sealed cert + possession sig
                    // Challenge carries ONLY {nonce, receiver_device_pub} per correction A, no scope/caps/user data
                    let nonce_hex = v["nonce"].as_str().unwrap_or_default();
                    let recv_dpub_hex = v["receiver_device_pub"].as_str().unwrap_or_default();
                    if let (Ok(nonce_bytes), Ok(recv_dpub_bytes)) =
                        (hex::decode(nonce_hex), hex::decode(recv_dpub_hex))
                    {
                        if nonce_bytes.len() == 32 && recv_dpub_bytes.len() == 32 {
                            let mut nonce_arr = [0u8; 32];
                            nonce_arr.copy_from_slice(&nonce_bytes);
                            let mut recv_dpub_arr = [0u8; 32];
                            recv_dpub_arr.copy_from_slice(&recv_dpub_bytes);
                            // Build possession_msg with 0x02 binding_type, binding_value=nonce, scope own, caps_digest own, cert_hash own, sender=own, receiver=challenger's
                            // For minimal, try to get local device cert for this machine
                            if let Some(local_cert) = ports.identity.local_device_cert() {
                                let scope = filament_id::IntroScope::User.to_byte(); // User-scope for introduce, from own token
                                let caps = "transfer";
                                let caps_d = filament_id::caps_digest(caps);
                                let chash = filament_id::cert_hash(&local_cert);
                                let sender_dpub = local_cert.device_pub;
                                // Possession_msg 8-field: tag, type 0x02, nonce, scope, caps_digest, cert_hash, sender, receiver
                                let msg = filament_id::possession_msg(
                                    0x02,
                                    &nonce_arr,
                                    scope,
                                    &caps_d,
                                    &chash,
                                    &sender_dpub,
                                    &recv_dpub_arr,
                                );
                                if let Ok(sig) = host.overlay_sign_possession(&msg) {
                                    // For introduce path, identity-expose goes over DIRECT A-B DTLS data channel (the introduced pair's OWN transport,
                                    // whose DTLS keys the introducer/hub does NOT know). This is E2E encrypted, so unsealed is actually FINE and BETTER than
                                    // sealing with HKDF(fresh_secret) (which introducer CAN open, since it minted fresh_secret). DTLS gives true A-B E2E,
                                    // introducer is BLIND (cannot read cert), which is stronger. No sealing needed for introduce when sent over direct A-B transport.
                                    // For pair path (0x01), we DO seal via signal path with HKDF(K) because signal goes via server.
                                    let _inner = json!({
                                        "cert": local_cert.to_json(),
                                        "possession_sig": hex::encode(sig)
                                    });
                                    if let Some(t) = conn.transport_of(&pid) {
                                        let payload = json!({
                                            "type": "identity-expose",
                                            "v": 2,
                                            "binding_type": 0x02,
                                            "nonce": hex::encode(nonce_arr),
                                            "cert": local_cert.to_json(),
                                            "possession_sig": hex::encode(sig)
                                        });
                                        let _ = t.send_control(&payload).await;
                                    }
                                }
                            }
                        }
                    }
                }
                #[cfg(feature = "mesh")]
                Some("identity-expose") => {
                    // Received sealed or unsealed identity-expose for introduce path (0x02)
                    // For PAKE path we already handle sealed with possession in pair_cmd, this is for introduce path
                    // Verify against held nonce, own scope/caps, cert_hash locally rebuilt, etc.
                    // For minimal, if we have pending nonce for this peer, verify and store
                    // This is the receiver side (we generated nonce, now receiving expose)
                    let nonce_hex = v["nonce"].as_str().unwrap_or_default();
                    if let Ok(nonce_bytes) = hex::decode(nonce_hex) {
                        if nonce_bytes.len() == 32 {
                            let mut nonce_arr = [0u8; 32];
                            nonce_arr.copy_from_slice(&nonce_bytes);
                            // Check held nonce matches and is single-use
                            if let Some((held_nonce, _ts, _held_recv_dpub)) =
                                identity_nonces.get(&pid)
                            {
                                if held_nonce == &nonce_arr {
                                    // Nonce matches, now verify cert and possession sig
                                    if let Some(cert_json) = v.get("cert") {
                                        if let Some(cert) =
                                            identity::DeviceCert::from_json(cert_json)
                                        {
                                            if cert.verify(identity::now_secs()).is_ok() {
                                                // Verify possession sig
                                                if let Some(sig_hex) =
                                                    v.get("possession_sig").and_then(|x| x.as_str())
                                                {
                                                    if let Ok(sig_bytes) = hex::decode(sig_hex) {
                                                        if sig_bytes.len() == 64 {
                                                            let mut sig_arr = [0u8; 64];
                                                            sig_arr.copy_from_slice(&sig_bytes);
                                                            // Recompute possession_msg with held nonce, own scope/caps, etc.
                                                            let scope =
                                                                filament_id::IntroScope::User
                                                                    .to_byte(); // from own token, not echoed
                                                            let caps_d = filament_id::caps_digest(
                                                                "transfer",
                                                            ); // own caps
                                                            let chash =
                                                                filament_id::cert_hash(&cert);
                                                            if let Ok(own_dpub) =
                                                                host.overlay_pubkey()
                                                            {
                                                                let sender_dpub = cert.device_pub;
                                                                let receiver_dpub = own_dpub; // our own device_pub as receiver
                                                                let msg =
                                                                    filament_id::possession_msg(
                                                                        0x02,
                                                                        &nonce_arr,
                                                                        scope,
                                                                        &caps_d,
                                                                        &chash,
                                                                        &sender_dpub,
                                                                        &receiver_dpub,
                                                                    );
                                                                if filament_id::verify_possession_sig(&cert.device_pub, &msg, &sig_arr).is_ok() {
                                                                    // Anti-reflection, narrowed to device_pub (#41). The outer `if let` is kept
                                                                    // only to preserve the if/else-if chain with the enrollment branch below;
                                                                    // the reflection test itself now compares cert.device_pub against own_dpub
                                                                    // (this machine's LOCAL device pubkey, from the enclosing
                                                                    // overlay_pubkey_bytes()), so a same-owner fleet device (different device_pub,
                                                                    // same user key) is admitted instead of refused. This 0x02 path also binds
                                                                    // receiver_dpub in the possession_msg, so device_pub here is defense-in-depth.
                                                                    if host.user_key().is_some() {
                                                                        if cert.device_pub == own_dpub {
                                                                            // self, refuse
                                                                        } else {
                                                                            // Store as provisional, then promote at overlay after check
                                                                            let _ = ports.identity.store_provisional_identity(&format!("peer-{}", pid), &cert);
                                                                            // Store identity on the link for capability authorization
                                                                            if let Some(l) = conn.link_mut(&pid) {
                                                                                l.identity_device_pub = Some(cert.device_pub);
                                                                                l.identity_user_pub = Some(cert.user_pub);
                                                                                l.identity_binding = cap::BindingStrength::Proven;
                                                                                l.identity_state = cap::IdentityState::Resolved;
                                                                                l.identity_cert_expires = Some(cert.expires);
                                                                            }
                                                                            // The peer by name, not its raw signaling id.
                                                                            let who = conn.link(&pid).map(|l| l.label().to_string()).unwrap_or_else(|| pid.to_string());
                                                                            let line = format!("  {} identity verified for peer {}", log.paint(Tone::Ok, log.glyph_ok()), who);
                                                                            // A raw id is an internal: -v only.
                                                                            if who.as_str() == &pid[..] { log.debug(&line) } else { log.say(&line) }
                                                                            // Erase held nonce single-use
                                                                            identity_nonces.remove(&pid);
                    }
                } else if let Some(uk) = host.user_key() {
                    // Enrollment channel: an ephemeral device is trying to enroll.
                    // Recognize peers on enroll_channel(own_owner_pub) and dial them.
                    let ek = ports.identity.enroll_channel(&uk.public_key_bytes());
                    if v["channel"].as_str() == Some(&ek) {
                        let pid = v["id"].as_str().unwrap_or_default().to_string();
                        if !conn.links.contains_key(&pid) && !conn.direct_pending.contains_key(&pid) {
                            log.debug(&format!("enrollment peer appeared on channel, dialing"));
                        }
                        let r = conn.maybe_adopt(&v, true).await;
                        peer_step(daemon, &pid, "enrollment adoption", r, log.as_ref())?;
                    }
                }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Some("file-offer") => {
                    let Some(t) = conn.transport_of(&pid) else {
                        crate::conn::dropped_no_transport(log.as_ref(), &pid, "file-offer");
                        continue;
                    };
                    // L1-a (shared-room hardened): on the code path, accept bytes
                    // ONLY from the peer whose ephemeral SPAKE2 ceremony confirmed
                    // (the authenticated sender). Anything else, a pre-auth offer, a
                    // decoy / unrelated room peer, or an offer from a DIFFERENT peer
                    // than the one that authenticated, is refused. (Previously this
                    // only gated the single latched peer, so a decoy could slip an
                    // offer past while we were still authenticating; now it cannot.)
                    // If no peer has authenticated yet, the overall watchdog still
                    // fails loudly should the real sender never confirm.
                    if recv_code_path
                        && (!recv_pake_done || !conn.holds_code_authority(&pid).await)
                    {
                        // A pre-auth offer from a peer we are STILL authenticating
                        // (it has a live ceremony) is buffered, not lost: the offer
                        // and the sender's confirm crossed on the wire. If that peer
                        // wins auth we replay it; if its ceremony is dropped, the
                        // buffered offer dies with it. A confirmed-but-different peer
                        // (a decoy that authenticated nothing) is simply ignored.
                        if !recv_pake_done && st.recv_cers.contains_key(&pid) {
                            st.recv_pending_offers.insert(
                                pid.clone(),
                                DeferredControl { value: v.clone(), source: event_source },
                            );
                            log.debug(
                                "buffering a pre-auth file-offer until its ceremony confirms",
                            );
                        } else {
                            log.debug(
                                "ignoring file-offer from a peer that has not authenticated via ephemeral PAKE",
                            );
                            // The ceremony's own sid on a link the confirmation
                            // does not cover: that connection was rebuilt.
                            let rebuilt = recv_pake_done
                                && conn
                                    .code_session
                                    .as_ref()
                                    .is_some_and(|session| session.sid() == pid.as_str());
                            if rebuilt && !recv_code_rebuilt_said {
                                recv_code_rebuilt_said = true;
                                log.critical(&log.paint(
                                    Tone::Warn,
                                    "the connection to the sender was rebuilt after the code was confirmed; nothing more is accepted on this code. Ask for a FRESH code.",
                                ));
                            }
                        }
                        continue;
                    }
                    // Same race, one layer over: this peer's `fleet-hello` has
                    // not landed yet, so its link still reads binding=None and
                    // the gate below would decline a peer that is seconds from
                    // being Proven. Buffer rather than decide. Bounded by the
                    // link: `fleet-hello` either verifies (we replay) or is
                    // rejected and the link is dropped (the entry goes with it),
                    // so a peer cannot park offers here indefinitely.
                    // "Could this link still prove itself?" is the question, and
                    // `fleet_pending` alone answers a NARROWER one: "have we already
                    // classified it?". The offer can arrive before ChannelReady has
                    // run for that pid, so the set is still empty and the gate
                    // decides against a peer that is seconds from being Proven,
                    // declining with "not in auth key caps" against the empty
                    // ceiling an unverified fleet link is born with. Measured as the
                    // dominant failure once the active-slot bug was fixed: 3 of 4
                    // remaining failures were this decline, not a timeout.
                    //
                    // `__fleet_waited` marks an offer that has already served its
                    // grace, so a peer that never proves itself is decided normally
                    // instead of deferred forever.
                    // MEASURED, and the wider condition was WORSE. Broadening this
                    // to "any untrusted fleet-shaped link could still verify" took
                    // sibling sends from 11/15 to 3/15: `fleet_shaped_link` is true
                    // for nearly every such link, so offers whose hello had ALREADY
                    // been handled were parked too, waited out the full grace, and
                    // were then declined anyway. `fleet_pending` is the honest
                    // predicate because it means "a hello is actually coming".
                    let already_waited = v["__fleet_waited"].as_bool() == Some(true);
                    if !already_waited
                        && crate::recv::fleet::identity_pending(
                            &conn,
                            &pid,
                            fleet_pending.contains(&pid),
                            fleet_verified.contains(&pid),
                        )
                    {
                        log.debug(&format!(
                            "deferring file-offer from {pid}: fleet identity still verifying"
                        ));
                        if cfg!(feature = "fleet") {
                            fleet_deferred_offers.push((
                                pid.clone(),
                                DeferredControl { value: v.clone(), source: event_source },
                                Instant::now() + fleet_offer_grace,
                            ));
                        }
                        continue;
                    }
                    let id = v["id"].as_str().unwrap_or_default().to_string();
                    let sid = v["sid"].as_u64().unwrap_or(0) as u32;
                    // Never trust a remote name: reduce it to a safe single path
                    // component (basename only, no path separators, no control
                    // bytes). See safe_incoming_name.
                    let raw = v["name"].as_str().unwrap_or("file.bin");
                    let name = filament_transfer::safe_incoming_name(raw);
                    let size = v["size"].as_u64().unwrap_or(0);
                    let offer_head = v["head"].as_str().map(|s| s.to_string());
                    // P4 (GAP-5): the sender's whole-file sha256 (absent for an old
                    // peer). Used to verify-on-completion + drive the delivery-ack.
                    let offer_full = v["full"].as_str().map(|s| s.to_string());
                    let is_resume = v["resume"].as_bool().unwrap_or(false);

                    // A retried offer for a file this dispatch already stored is
                    // not a new transfer. The sender retries the SAME `{uid}-{sid}`
                    // id when its delivery-ack was lost across a link rebuild;
                    // accepting it again stored a second copy and doubled the
                    // reported byte total. Re-ack with the stored name instead.
                    // Only an exact name/size/digest match counts: a reused id
                    // for different content falls through to the normal gates.
                    // Clone out and drop the guard here: the ack below awaits,
                    // and a std MutexGuard must not be held across it.
                    let already = ports
                        .env
                        .delivery
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&id).cloned());
                    if let Some(done) = already {
                        let same = done.name == name
                            && done.size == size
                            && match (&done.full, &offer_full) {
                                (Some(a), Some(b)) => a == b,
                                _ => true,
                            };
                        if same {
                            if let Some(t) = conn.transport_of(&pid) {
                                let mut ack = protocol::delivery_ack_msg(&id, sid);
                                ack["stored"] = serde_json::json!(done.stored_name);
                                let _ = t.send_control(&ack).await;
                            }
                            log.say(&log.paint(
                                Tone::Dim,
                                &format!(
                                    "  {name}: already delivered here; re-acked the sender's retry"
                                ),
                            ));
                            continue;
                        }
                    }
                    // Every byte of this transfer is here and its completion is
                    // running off the loop (the sender asked again, say over a
                    // rebuilt link). Decide this offer once that completion is
                    // answered, not against a partial being verified and
                    // renamed; tell the sender it is not forgotten meanwhile.
                    if let Some(c) = st.completing_id(&id) {
                        c.reoffers.push((
                            pid.clone(),
                            DeferredControl { value: v.clone(), source: event_source },
                        ));
                        let _ = t.send_control(&protocol::pending_msg(&id)).await;
                        log.debug(&format!(
                            "  {name}: offered again while its completion runs; deciding it after"
                        ));
                        continue;
                    }

                    // A pinned receive refuses unverifiable legacy offers and
                    // content with a different advertised digest before writing
                    // any bytes. For a match, the ordinary completion path still
                    // hashes the received file and checks it against `offer_full`.
                    if let Some(expected) = expect_sha256.as_deref() {
                        if !sha256_matches(expected, offer_full.as_deref()) {
                            let reason = if offer_full.is_some() {
                                "offered file SHA-256 does not match --expect-sha256"
                            } else {
                                "sender did not provide a whole-file SHA-256 required by --expect-sha256"
                            };
                            log.critical(&log.paint(
                                Tone::Err,
                                &format!(
                                    "  refused {name} from {}: {reason}",
                                    conn.link(&pid).map(|l| l.name.as_str()).unwrap_or_default()
                                ),
                            ));
                            note_refusal(
                                &report,
                                daemon,
                                &name,
                                size,
                                "sha256_mismatch",
                                reason,
                                RefusalClass::Denied,
                            );
                            let r = t.send_control(&protocol::decline_msg(&id)).await;
                            peer_step(daemon, &pid, "digest refusal", r, log.as_ref())?;
                            continue;
                        }
                    }

                    let part_path = dir.join(format!("{name}.part"));
                    let meta_path = dir.join(format!("{name}.part.meta"));
                    // C7: a partial counts only if size matches AND the
                    // content head matches (when both sides have one).
                    let mut offset = 0u64;
                    // P4: the whole-file digest persisted with the partial, so a
                    // resume after a process restart can still verify-on-completion
                    // even if this particular re-offer omits `full`.
                    let mut prior_full: Option<String> = None;
                    // Stdout cannot resume: a same-named partial in the
                    // directory is not this stream's.
                    if !to_stdout && part_path.is_file() {
                        let prior = std::fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
                        match PartMeta::load(&meta_path) {
                            Some(m) if m.size == size && prior <= size => {
                                let head_ok = match (&m.head, &offer_head) {
                                    (Some(a), Some(b)) => a == b,
                                    _ => true, // legacy peer, size-only fallback
                                };
                                if head_ok {
                                    offset = prior;
                                    prior_full = m.full;
                                } else {
                                    // DEBUG, resilience internal (resume mismatch, restart).
                                    log.debug(&format!(
                                        "{name}: same name+size but different content, restarting from 0"
                                    ));
                                }
                            }
                            _ => {}
                        }
                    }

                    // #30 GAP 2 / #161: hold the offer while identity resolution
                    // is pending. Do NOT decide the offer with an un-resolved
                    // sender.
                    //
                    // #30 (authoritative): if a possession-sig challenge is still
                    // in flight and the binding is not yet Proven, do NOT decide
                    // on Inferred now: the identity-expose that flips us to
                    // Proven is a SEPARATE event this single-consumer loop must
                    // be free to process, so blocking inline would deadlock.
                    //
                    // #161 (both modes, typed-code path): the buffered offer is
                    // replayed at PAKE confirm BEFORE DirectReady issues the 0x02
                    // identity challenge, so the first offer always arrives with
                    // identity unresolved. Revocation is mode-independent (the
                    // #158 absolute Deny fires in both modes), so accepting a
                    // legacy-trusted offer with cert_revoked_for(None)=false lets
                    // a revoked device push a transfer before its stored revoked
                    // cert resolves. Hold the offer while identity is unresolved,
                    // bounded by RECV_IDENTITY_HOLD_DEADLINE from first sight.
                    //
                    // Both self-terminate: the pending_proven entry is removed on
                    // Proven OR its 3s deadline; the #161 hold clears at its own
                    // deadline and the offer below is then decided.
                    //
                    // #161 FAIL-CLOSED EXPIRY: if the hold clears with identity
                    // STILL unresolved on the typed-code path, DENY rather than
                    // proceed. Deciding a legacy-trusted offer with
                    // cert_revoked_for(None)=false would admit a device whose
                    // revocation cannot bind - #156 makes unidentified read as
                    // not-revoked by design, and #161's hold was the only thing
                    // standing between them. The operator is present by
                    // construction (they typed the code), so the cost of denial
                    // is a retry at the terminal, not a lost unattended
                    // transfer. A peer whose ceremony cannot resolve within the
                    // hold is either revoked or on a link the ceremony does not
                    // complete on; both must be refused, not admitted.
                    {
                        let (proven, link_ready, identity_state) = conn
                            .link(&pid)
                            .map(|l| {
                                (
                                    l.identity_binding == cap::BindingStrength::Proven,
                                    l.presence == Presence::Ready,
                                    l.identity_state,
                                )
                            })
                            .unwrap_or((false, false, cap::IdentityState::Pending));
                        let challenge_in_flight =
                            st.pending_proven.lock().unwrap().contains_key(&pid);
                        // A consented transfer may not be decided while its
                        // identity is merely Pending. On the code path consent
                        // is the ceremony itself; on a room it is -y/daemon plus
                        // the active peer selection. Explicit anonymous is a
                        // settled fact and skips the hold.
                        let consented_peer = consented_identity_peer(
                            &conn,
                            &pid,
                            recv_code_path,
                            recv_pake_done,
                            yes,
                            daemon,
                        ).await;
                        let identity_hold = consented_peer
                            && identity_state == cap::IdentityState::Pending;
                        let expired = if identity_hold && link_ready {
                            recv_identity_hold
                                .entry(pid.clone())
                                .or_insert_with(filament_transport::clock::Instant::now)
                                .elapsed()
                                >= RECV_IDENTITY_HOLD_DEADLINE
                        } else {
                            false
                        };
                        let hold = if identity_hold {
                            if !link_ready {
                                // Transport still establishing (the direct-blocked
                                // fallback brings WebRTC up AFTER PAKE, and the
                                // ChannelReady re-issue delivers the challenge when
                                // it does). Hold without starting the clock.
                                true
                            } else {
                                !expired
                            }
                        } else {
                            host.cap_authoritative() && challenge_in_flight && !proven
                        };
                        if hold {
                            if identity_hold {
                                let due = recv_identity_resent
                                    .get(&pid)
                                    .map(|at| at.elapsed() >= Duration::from_millis(500))
                                    .unwrap_or(true);
                                if !identity_nonces.contains_key(&pid) {
                                    // The readiness site may have run before this
                                    // peer became the consented target (a room
                                    // adoption can select it later), so no
                                    // challenge exists yet. Issue one now.
                                    ports
                                        .identity
                                        .issue_proven_challenge_and_hold(
                                            &conn,
                                            &pid,
                                            &t,
                                            &st.pending_proven,
                                            &mut identity_nonces,
                                        )
                                        .await;
                                    recv_identity_resent.insert(pid.clone(), Instant::now());
                                } else if due
                                    && ports
                                        .identity
                                        .resend_identity_challenge(
                                            &t,
                                            &pid,
                                            &identity_nonces,
                                        )
                                        .await
                                {
                                    recv_identity_resent.insert(pid.clone(), Instant::now());
                                }
                            }
                            let rtx = tx.clone();
                            let rpid = pid.clone();
                            let rv = v.clone();
                            let rsource = event_source;
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                let _ = rtx.send(
                                    DeferredControl { value: rv, source: rsource }
                                        .into_event(&rpid),
                                );
                            });
                            continue;
                        }
                        if identity_hold && expired {
                            // #161 FAIL-CLOSED EXPIRY. The consented path held the
                            // offer while identity was merely Pending. If that
                            // deadline passes without either a certificate
                            // (Resolved) or an explicit identity-unavailable
                            // (ExplicitlyUnavailableAnonymous), there is no
                            // identity fact to decide on. Refuse rather than
                            // reach the policy site in the ordering window.
                            log.say(
                                "the sender's identity did not settle after consent; refusing the transfer, retry the send",
                            );
                            let reason =
                                "the sender's identity could not be established; a fresh code is required";
                            let r = t
                                .send_control(&policy_decline_msg(&id, Some(reason)))
                                .await;
                            peer_step(daemon, &pid, "identity-timeout decline", r, log.as_ref())?;
                            continue;
                        }
                    }

                    // C14/C22: consent. -y accepts everything; a resume of a
                    // partial we already said yes to auto-accepts; a verified
                    // device auto-accepts; otherwise the question joins the
                    // pending queue and the answer arrives via StdinLine, a
                    // per-process token marks re-enqueued offers so a remote
                    // peer can't forge "already consented".
                    //
                    // A LAN link is deliberately untrusted/un-Proven, but its
                    // local handshake already verified the sender's pair-secret
                    // MAC. For the BASELINE transfer capability every paired
                    // device holds, an exact authenticated DEVICE reservation
                    // that is still the current store's binding is as good as the
                    // legacy trust flag. Nothing is set on the link and no
                    // owner/worker capability is implied; under authoritative
                    // mode the trust floor still refuses it.
                    let lan_sender = conn.authenticated_lan_peer(&pid);
                    let sender_name = lan_sender
                        .clone()
                        .unwrap_or_else(|| conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default());
                    let link_trusted = conn.link(&pid).map(|l| l.trusted).unwrap_or(false);
                    // Consent only; the trust floor below still sees the real flag.
                    let consent_trusted = link_trusted || lan_sender.is_some();
                    let consented =
                        v["__consent"].as_str() == Some(ports.env.consent_token.as_str());
                    // Legacy (pre-capability) decision, per mode.
                    // A code is consent: the person typed the code this
                    // sender's ceremony was bound to, which is what `receive
                    // --help` promises ("`receive <code>` never asks"). It
                    // asked `accept? [y/N]` anyway at a terminal. Only the
                    // ceremony peer carries that consent, never a bystander.
                    let code_consent = recv_code_path
                        && recv_pake_done
                        && conn.holds_code_authority(&pid).await;
                    let legacy_ok = offer_has_consent(
                        daemon,
                        yes,
                        consented,
                        consent_trusted,
                        is_resume && offset > 0,
                        code_consent,
                    );
                    // Capability layer evaluated unconditionally (shadow samples the
                    // legacy-allowed population); legacy stands in shadow, cap gates
                    // under TUNLION_CAP_AUTHORITATIVE.
                    let authoritative = host.cap_authoritative();
                    // Fleet auto-mesh: a sibling (certificate-admitted, never
                    // paired) lands a file only with an explicit grant, read
                    // before peer_authz resolves anything (see below).
                    let sibling =
                        crate::shell_gate::sibling_facts(&conn, &pid, cap::CAP_TRANSFER);
                    // Fleet transfer scope, enforced by construction and VERIFIED
                    // here (not hardcoded `true`, which asserted a bound nothing
                    // checked). The offered name is basename-only (see ~14095:
                    // `Path::new(raw).file_name()`, "never trust a remote name with
                    // path separators") and lands in the receiver's OWN drop dir
                    // `dir`, which the sender cannot redirect. Assert the landing
                    // path is within `dir` so a future regression in the sanitizer
                    // or in how `dir` is derived TRIPS the gate (fails closed to
                    // grant-only) instead of silently widening scope. NOTE: this is
                    // a LEXICAL check; a symlink planted at the final `.part` create
                    // could still redirect the write; that is closed separately by the
                    // plain-file-only (O_NOFOLLOW/O_EXCL) write hardening tracked as
                    // a fleet-trust follow-up.
                    let landing = dir.join(&name);
                    let landing_in_bounds =
                        filament_transfer::path_bounds::path_within(&dir, &landing);
                    let (ok, xfer_deny_reason, xfer_gate) = file_offer_transfer_gate(
                        &mut conn,
                        &pid,
                        &sibling,
                        legacy_ok,
                        link_trusted,
                        authoritative,
                        landing_in_bounds,
                        &sender_name,
                        log.as_ref(),
                    );
                    // Under authoritative, a capability Deny hard-declines
                    // immediately: no prompt, skip the accept path entirely.
                    if let Some(reason) = cap::transfer_gate_decision(&xfer_gate, authoritative) {
                        log.say(&log.paint(
                            Tone::Dim,
                            &format!("  declined {name} from {sender_name} ({reason})",),
                        ));
                        if daemon {
                            host.enqueue_request_if_requestable(&sender_name, "transfer");
                        }
                        note_refusal(
                            &report,
                            daemon,
                            &name,
                            size,
                            "denied",
                            &format!("declined {name} from {sender_name} ({reason})"),
                            RefusalClass::Denied,
                        );
                        let r = t
                            .send_control(&policy_decline_msg(&id, Some(reason.as_str())))
                            .await;
                        peer_step(daemon, &pid, "decline", r, log.as_ref())?;
                        continue;
                    }
                    if !ok {
                        if !daemon && ports.env.interactive_terminal && xfer_deny_reason.is_none() {
                            st.pending.push_back((
                                pid.clone(),
                                DeferredControl { value: v.clone(), source: event_source },
                            ));
                            // The sender's no-answer timeout must not fire on a
                            // person who is still deciding; tell it so.
                            let _ = t.send_control(&protocol::pending_msg(&id)).await;
                            st.question_open
                                .store(true, std::sync::atomic::Ordering::Relaxed);
                            if st.pending.len() == 1 {
                                // C25: the question is a PERMANENT line first
                                // (nothing can be asked invisibly), with the
                                // sticky as the live answer tail.
                                let q =
                                    offer_question(log.as_ref(), &sender_name, &name, size, paired);
                                log.say(&q);
                                front_question(conn.present.as_ref(), log.as_ref(), &q, true);
                                st.question_shown = Instant::now();
                            }
                            continue; // decision arrives later via StdinLine
                        }
                        // #213: surface the REAL gate reason. In shadow mode a
                        // consent denial returns cap_reason None, so xfer_deny_reason
                        // is Some exactly when the gate refused for a real reason
                        // (revocation, ceiling, authoritative) - surface it. The tty
                        // hint is ONLY for the None case: an unanswered consent
                        // prompt on a non-tty, where passing -y genuinely changes the
                        // outcome. Telling a user to pass a flag they already passed,
                        // for a decision no flag can change, is how a green security
                        // property turns unmeasurable.
                        log.say(&log.paint(
                            Tone::Dim,
                            &format!(
                                "  declined {name} from {sender_name} ({})",
                                if daemon {
                                    xfer_deny_reason.as_deref().unwrap_or("unverified peer")
                                } else if let Some(reason) = xfer_deny_reason.as_deref() {
                                    reason
                                } else {
                                    "no tty, use -y to auto-accept"
                                }
                            ),
                        ));
                        match xfer_deny_reason.as_deref() {
                            Some(reason) => note_refusal(
                                &report,
                                daemon,
                                &name,
                                size,
                                "denied",
                                &format!("declined {name} from {sender_name} ({reason})"),
                                RefusalClass::Denied,
                            ),
                            None => note_refusal(
                                &report,
                                daemon,
                                &name,
                                size,
                                "no_tty",
                                &format!(
                                    "declined {name} from {sender_name}: no tty to ask on and no -y"
                                ),
                                RefusalClass::Usage,
                            ),
                        }
                        let r = t
                            .send_control(&policy_decline_msg(&id, xfer_deny_reason.as_deref()))
                            .await;
                        peer_step(daemon, &pid, "decline", r, log.as_ref())?;
                        continue;
                    }

                    // C23: never run two streams into one .part, a rejoin
                    // can re-offer a file whose first stream is still live;
                    // accepting both corrupted the path and crashed on the
                    // second rename. First stream wins.
                    //
                    // P0 (GAP-1) exception: a STALL repair re-offers the same file
                    // (resume:true) on a FRESH transport while the OLD stream's
                    // by_sid entry may still linger (its data path went dark). If
                    // the existing stream's transport is itself STALLED past the
                    // threshold, the "first stream" is the wedged one, flush it to
                    // its .part and accept the resume on the live link instead of
                    // declining (a decline would mark the SENDER's transfer done
                    // and abort the recovery). A genuinely FLOWING duplicate still
                    // wins as before.
                    let want_part = dir.join(format!("{name}.part"));
                    if !to_stdout {
                        let dup_keys: Vec<(String, u32)> = st
                            .by_sid
                            .iter()
                            .filter(|(_, inc)| inc.part_path == want_part)
                            .map(|(k, _)| k.clone())
                            .collect();
                        if !dup_keys.is_empty() {
                            // Is ANY existing stream for this file still flowing?
                            //
                            // Not when the same sender re-offers with resume:
                            // it only does that once it judged its own stream
                            // dead (a channel that died, a stall), and when it
                            // re-dialed the same signaling id, `transport_of`
                            // here is the FRESH link, idle for milliseconds
                            // because the offer just arrived on it. Read as
                            // "still flowing", the resume was ignored and the
                            // repaired send never moved another byte.
                            let same_sender_resume = resume_replaces_own_stream(
                                is_resume,
                                dup_keys.iter().map(|k| {
                                    let inc = st.by_sid.get(k);
                                    Lingering {
                                        pid: k.0.as_str(),
                                        id: inc.map(|i| i.id.as_str()).unwrap_or_default(),
                                        accepted_on: inc.and_then(|i| i.accepted_on),
                                    }
                                }),
                                &pid,
                                &id,
                                conn.link(&pid).map(|l| l.source),
                            ) || transfer_moved_link(
                                dup_keys.iter().map(|k| {
                                    (
                                        k.0.as_str(),
                                        st.by_sid.get(k).map(|i| i.id.as_str()).unwrap_or_default(),
                                        conn.link(&k.0).and_then(|l| l.verified_name.as_deref()),
                                    )
                                }),
                                &pid,
                                &id,
                                conn.link(&pid).and_then(|l| l.verified_name.as_deref()),
                            );
                            let any_flowing = !same_sender_resume
                                && dup_keys.iter().any(|(p, _)| {
                                    conn.transport_of(p)
                                        .map(|t| t.idle_ms() < net::stall_ms())
                                        .unwrap_or(false)
                                });
                            if any_flowing {
                                // A real concurrent duplicate, first (flowing)
                                // stream wins. Ignore WITHOUT marking the sender
                                // done (a benign skip, not a user decline).
                                log.say(&log.paint(
                                    Tone::Dim,
                                    &format!(
                                        "  (duplicate offer for {name} ignored, already receiving it)"
                                    ),
                                ));
                                continue;
                            }
                            // The lingering stream(s) are STALLED, flush their
                            // partials to disk and drop them so the resume below
                            // re-opens the .part from its saved offset. The
                            // resume reads the offset the writes left (the
                            // file's length and its meta), not what reached the
                            // platter, so the fsync is for a crash only and runs
                            // on its own task: awaited here it held the loop for
                            // as long as the disk took.
                            for k in dup_keys {
                                if let Some(inc) = st.by_sid.remove(&k) {
                                    st.park(&host, inc);
                                }
                            }
                        }
                    }

                    // `-o -` has no `.part` to key the C23 guard above on, so it
                    // used to skip it: a re-offer of a transfer whose stream was
                    // still open (a path promote mid-transfer, a rebuilt link)
                    // opened a SECOND stdout sink, both wrote, and the reader got
                    // the file plus the first stream's prefix while the second
                    // sink's own digest said "verified". Stdout cannot seek, so a
                    // transfer has exactly one sink: the re-offer continues it
                    // from what it already wrote, or, while that stream is still
                    // flowing, is ignored as the same duplicate a file's is.
                    if to_stdout {
                        let offering_sender = conn.link(&pid).and_then(|l| l.verified_name.clone());
                        let dup_keys = stdout_streams_of_transfer(
                            st.by_sid.iter().filter(|(_, inc)| inc.stdout.is_some()).map(|(k, inc)| {
                                (k, inc.id.as_str(), inc.sender.as_deref())
                            }),
                            &pid,
                            &id,
                            offering_sender.as_deref(),
                        );
                        if !dup_keys.is_empty() {
                            let same_sender_resume = resume_replaces_own_stream(
                                is_resume,
                                dup_keys.iter().map(|k| {
                                    let inc = st.by_sid.get(k);
                                    Lingering {
                                        pid: k.0.as_str(),
                                        id: inc.map(|i| i.id.as_str()).unwrap_or_default(),
                                        accepted_on: inc.and_then(|i| i.accepted_on),
                                    }
                                }),
                                &pid,
                                &id,
                                conn.link(&pid).map(|l| l.source),
                            );
                            let any_flowing = !same_sender_resume
                                && dup_keys.iter().any(|(p, _)| {
                                    conn.transport_of(p)
                                        .map(|t| t.idle_ms() < net::stall_ms())
                                        .unwrap_or(false)
                                });
                            if any_flowing {
                                log.say(&log.paint(
                                    Tone::Dim,
                                    &format!(
                                        "  (duplicate offer for {name} ignored, already receiving it)"
                                    ),
                                ));
                                continue;
                            }
                            let mut open: Vec<IncomingFile> =
                                dup_keys.iter().filter_map(|k| st.by_sid.remove(k)).collect();
                            // One sink per transfer is what this keeps true, so
                            // there is at most one; any other would be the bug.
                            let inc = open.remove(0);
                            let written = inc
                                .stdout
                                .as_ref()
                                .and_then(|s| s.lock().ok().map(|s| s.written()))
                                .unwrap_or(0);
                            log.debug(&format!(
                                "{name}: re-offered on a new stream, continuing stdout at {}",
                                crate::present::human(written)
                            ));
                            // The old stream's writers keep their own counters:
                            // whatever they still put lands in the same in-order
                            // sink, which skips bytes it already wrote.
                            let full = inc.full.clone().or(offer_full.clone());
                            st.by_sid.insert(
                                (pid.clone(), sid),
                                IncomingFile {
                                    full,
                                    inflight: Arc::new(AtomicI64::new(0)),
                                    end_seen: Arc::new(AtomicBool::new(false)),
                                    completion: Arc::new(crate::recv::CompletionGate::default()),
                                    ack_sid: 0,
                                    sender: offering_sender,
                                    accepted_on: conn.link(&pid).map(|l| l.source),
                                    ..inc
                                },
                            );
                            let mut accept = protocol::accept_msg(&id, written);
                            accept["sequential"] = json!(true);
                            t.send_control(&accept).await?;
                            continue;
                        }
                    }

                    if to_stdout {
                        // Pipe mode: no part files, no resume, pure stream.
                        // Write through a dup of fd 1 so dropping the writer
                        // never closes the process's real stdout. A dup, not
                        // an open of /dev/stdout: that reopen re-checks the
                        // pipe's permissions and failed with a bare EACCES
                        // under a privilege drop (see `dup_stdout`).
                        // (Windows: -o - is not supported yet; see G-e.)
                        #[cfg(not(unix))]
                        {
                            bail!("-o - (stdout streaming) is not supported on this platform yet");
                        }
                        #[cfg(unix)]
                        {
                            let out = crate::recv::dup_stdout().context(STDOUT_DUP_FAILED)?;
                            let sink_out = out.try_clone().context(STDOUT_DUP_FAILED)?;
                            // A pipe cannot seek, so stdout gets an in-order
                            // writer (StdoutSink) instead of positional writes,
                            // which failed every `-o - | reader` with ESPIPE. It
                            // hashes what it writes, so the stream is verified
                            // against the offered digest and acked like a file.
                            let sink = Arc::new(std::sync::Mutex::new(
                                crate::recv::StdoutSink::sharing(
                                    sink_out,
                                    crate::recv::process_stdout_ledger(),
                                ),
                            ));
                            st.by_sid.insert(
                                (pid.clone(), sid),
                                IncomingFile {
                                    id: id.clone(),
                                    name,
                                    size,
                                    received: Arc::new(AtomicU64::new(0)),
                                    ranges: Arc::new(std::sync::Mutex::new(vec![])),
                                    file: Arc::new(out),
                                    part_path: PathBuf::new(),
                                    full: offer_full.clone(),
                                    inflight: Arc::new(AtomicI64::new(0)),
                                    end_seen: Arc::new(AtomicBool::new(false)),
                                    completion: Arc::new(crate::recv::CompletionGate::default()),
                                    ack_sid: 0,
                                    last_tick: 0,
                                    bar: conn.present.progress("(stdout)", size),
                                    write_err: Arc::new(std::sync::Mutex::new(None)),
                                    stdout: Some(sink),
                                    sender: conn.link(&pid).and_then(|l| l.verified_name.clone()),
                                    accepted_on: conn.link(&pid).map(|l| l.source),
                                },
                            );
                            // Ask for ONE in-order stream: split across parallel
                            // links, the second half would have to be held in
                            // memory until the first had been written. An older
                            // sender ignores this and the sink holds a bounded
                            // amount instead. Stdout cannot resume, so offset 0.
                            let mut accept = protocol::accept_msg(&id, 0);
                            accept["sequential"] = json!(true);
                            t.send_control(&accept).await?;
                            continue;
                        }
                    }
                    // The inbox may have been deleted while this ran: recreate it,
                    // or refuse with that reason (not "No such file or directory").
                    match crate::recv::files::ensure_inbox(host.as_ref(), &dir) {
                        Ok(true) => log.say(&log.paint(
                            Tone::Warn,
                            &format!("  the inbox {} was missing; recreated it", dir.display()),
                        )),
                        Ok(false) => {}
                        Err(e) => {
                            let (token, msg) = crate::recv::files::inbox_refusal(&dir, &name, &e);
                            log.critical(&log.paint(
                                Tone::Err,
                                &format!("  refused {name} from {sender_name}: {msg}"),
                            ));
                            note_refusal(
                                &report,
                                daemon,
                                &name,
                                size,
                                token,
                                &msg,
                                crate::recv::report::storage_kind(token),
                            );
                            let r = t
                                .send_control(&protocol::refuse_msg(&id, token, &msg))
                                .await;
                            peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                            continue;
                        }
                    }
                    // Refuse up front what cannot fit. Discovering ENOSPC half way
                    // through used to read as a CORRUPT file ("checksum still wrong
                    // after 3 re-fetches") on this side and "the receiver may have
                    // gotten nothing" on the sender's, when the truth was one line:
                    // the disk is full. Unknown free space (a platform that cannot
                    // say) accepts, and a write that then fails is caught below.
                    let need = size.saturating_sub(offset);
                    if let Some(free) = host.free_space(&dir) {
                        if free < need {
                            let (token, msg) = crate::recv::files::storage_refusal(
                                Some(StorageFailure::NoSpace),
                                &name,
                                "",
                                Some(need),
                                Some(free),
                            );
                            log.critical(&log.paint(
                                Tone::Err,
                                &format!("  refused {name} from {sender_name}: {msg}"),
                            ));
                            note_refusal(
                                &report,
                                daemon,
                                &name,
                                size,
                                token,
                                &msg,
                                crate::recv::report::storage_kind(token),
                            );
                            let r = t
                                .send_control(&protocol::refuse_msg(&id, token, &msg))
                                .await;
                            peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                            continue;
                        }
                    }
                    // P4: the digest to verify against on completion, the current
                    // offer's, else the one persisted with the partial (resume).
                    let effective_full = offer_full.clone().or(prior_full);
                    // A per-file open failure DECLINES this one file (continue),
                    // matching the other offer-accept declines. It must never unwind
                    // the receive loop: that would kill every other in-flight transfer.
                    let file = if offset > 0 {
                        // DEBUG, resilience internal (receiver resuming from offset).
                        log.debug(&format!(
                            "{name}: resuming at {} ({:.0}%)",
                            crate::present::human(offset),
                            offset as f64 / size.max(1) as f64 * 100.0
                        ));
                        // Open with write mode (not append) so we can seek to any
                        // position for multi-stream out-of-order writes.
                        // safe_resume_part: RESOLVE_BENEATH on Linux, O_NOFOLLOW +
                        // fstat regular-file check on other Unix. NO O_EXCL (resume).
                        match crate::recv::safe_resume_part(&part_path).await {
                            Ok(f) => f,
                            Err(e) => {
                                // Typed refusal, never silence: a decline the sender
                                // never hears about is a sender that waits forever.
                                let (token, msg) = crate::recv::files::storage_refusal(
                                    host.storage_failure(&e),
                                    &name,
                                    &e.to_string(),
                                    None,
                                    None,
                                );
                                log.critical(&log.paint(
                                    Tone::Err,
                                    &format!("  refused {name} from {sender_name}: {msg}"),
                                ));
                                note_refusal(
                                    &report,
                                    daemon,
                                    &name,
                                    size,
                                    token,
                                    &msg,
                                    crate::recv::report::storage_kind(token),
                                );
                                let r = t
                                    .send_control(&protocol::refuse_msg(&id, token, &msg))
                                    .await;
                                peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                                continue;
                            }
                        }
                    } else {
                        // Restart-from-0: a leftover .part of different content/size
                        // (interrupted transfer, or a common filename from another
                        // peer) must not block the fresh create. safe_create_part uses
                        // O_EXCL to refuse a planted symlink, which EEXISTs on any
                        // leftover .part; that Err used to unwind the whole loop. Remove
                        // the stale partial first (unlinking a symlink drops the link,
                        // not its target); a symlink planted in the gap still trips
                        // O_EXCL and is declined below, not followed.
                        let _ = std::fs::remove_file(&part_path);
                        let created = match (PartMeta {
                            size,
                            head: offer_head,
                            full: effective_full.clone(),
                        }
                        .store(&meta_path))
                        {
                            Ok(()) => crate::recv::safe_create_part(&part_path).await,
                            Err(e) => Err(e),
                        };
                        match created {
                            Ok(f) => f,
                            Err(e) => {
                                // The create failed (disk full, a name the filesystem
                                // refuses, a read-only or unwritable folder). This used
                                // to be a debug line and a silent `continue`, so the
                                // sender re-offered forever. Say why, to both ends.
                                crate::recv::discard_partial(&part_path);
                                let (token, msg) = crate::recv::files::storage_refusal(
                                    host.storage_failure(&e),
                                    &name,
                                    &e.to_string(),
                                    None,
                                    None,
                                );
                                log.critical(&log.paint(
                                    Tone::Err,
                                    &format!("  refused {name} from {sender_name}: {msg}"),
                                ));
                                note_refusal(
                                    &report,
                                    daemon,
                                    &name,
                                    size,
                                    token,
                                    &msg,
                                    crate::recv::report::storage_kind(token),
                                );
                                let r = t
                                    .send_control(&protocol::refuse_msg(&id, token, &msg))
                                    .await;
                                peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                                continue;
                            }
                        }
                    };
                    let bar = conn.present.progress(&name, size);
                    crate::recv::transfer_truth::note_part(
                        &mut session_parts,
                        &name,
                        &part_path,
                        size,
                    );
                    let file = Arc::new(file.into_std().await);
                    let received = Arc::new(AtomicU64::new(offset));
                    let ranges = Arc::new(std::sync::Mutex::new(if offset > 0 {
                        vec![(0, offset)]
                    } else {
                        vec![]
                    }));
                    st.by_sid.insert(
                        (pid.clone(), sid),
                        IncomingFile {
                            id: id.clone(),
                            name,
                            size,
                            received,
                            ranges,
                            file,
                            part_path,
                            full: effective_full,
                            inflight: Arc::new(AtomicI64::new(0)),
                            end_seen: Arc::new(AtomicBool::new(false)),
                            completion: Arc::new(crate::recv::CompletionGate::default()),
                            ack_sid: 0,
                            last_tick: 0,
                            bar,
                            write_err: Arc::new(std::sync::Mutex::new(None)),
                            stdout: None,
                            sender: conn.link(&pid).and_then(|l| l.verified_name.clone()),
                            accepted_on: conn.link(&pid).map(|l| l.source),
                        },
                    );
                    // The accept could not be sent (the link died under us): drop
                    // the stream just registered. Its .part stays for the
                    // sender's resume on the next link.
                    let r = t.send_control(&protocol::accept_msg(&id, offset)).await;
                    if peer_step(daemon, &pid, "accept", r, log.as_ref())?.is_none() {
                        st.by_sid.remove(&(pid.clone(), sid));
                    }
                }
                // The sender stopped streaming this transfer ON THIS LINK and
                // will resume it on another (a warm send that fell back to its
                // own link, `l2::warm_send`). Keep the partial, release the
                // stream: left open, it would make the resume look like a
                // second stream into the same `.part` (C23) and be ignored.
                // Never on a code receive (a warm send is never a code send),
                // and never a `-o -` sink, which continues by transfer id.
                Some("file-park") => {
                    if recv_code_path || to_stdout {
                        continue;
                    }
                    let id = v["id"].as_str().unwrap_or_default();
                    let keys: Vec<(String, u32)> = st
                        .by_sid
                        .iter()
                        .filter(|((p, _), inc)| *p == pid && inc.id == id)
                        .map(|(k, _)| k.clone())
                        .collect();
                    for key in keys {
                        if let Some(inc) = st.by_sid.remove(&key) {
                            log.debug(&format!(
                                "{}: parked at {} for resume (the sender moved it to another link)",
                                inc.name,
                                crate::present::human(inc.received.load(Ordering::Relaxed))
                            ));
                            st.park(&host, inc);
                        }
                    }
                }
                // The sender could not read its own source part way through: the
                // partial here can never be completed from it, so it is removed,
                // never kept as junk (`unread`, `unread.part`, `unread.part.meta`
                // were left behind before this message existed).
                Some("file-cancel") => {
                    if !admit_code_stream_event(
                        &conn,
                        &mut code_authority_cache,
                        recv_code_path,
                        recv_pake_done,
                        &pid,
                        &mut st.by_sid,
                        log.as_ref(),
                        CodeStreamEvent::Cancel,
                    )
                    .await?
                    {
                        continue;
                    }
                    let id = v["id"].as_str().unwrap_or_default().to_string();
                    let reason: String = v["reason"]
                        .as_str()
                        .unwrap_or("the sender cancelled it")
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(300)
                        .collect();
                    // Every byte already arrived and the completion is running:
                    // its own check decides the file. Removing the partial by
                    // name below would pull it from under the completion.
                    if st.completing_id(&id).is_some() {
                        log.debug(&format!(
                            "  file-cancel for {id} after its last byte ({reason}); its completion decides"
                        ));
                        continue;
                    }
                    let keys: Vec<(String, u32)> = st
                        .by_sid
                        .iter()
                        .filter(|((p, _), inc)| *p == pid && inc.id == id)
                        .map(|(k, _)| k.clone())
                        .collect();
                    let remove_part = |part: &Path| {
                        let _ = std::fs::remove_file(part);
                        let mut meta = part.as_os_str().to_owned();
                        meta.push(".meta");
                        let _ = std::fs::remove_file(PathBuf::from(meta));
                    };
                    // The stream may already be parked (the sender's leave can
                    // land first and flush it out of the table), so the partial
                    // is also found by the name it was offered under.
                    let mut names: Vec<String> = Vec::new();
                    for k in keys {
                        if let Some(inc) = st.by_sid.remove(&k) {
                            if !to_stdout {
                                remove_part(inc.part_path.as_path());
                            }
                            names.push(inc.name.clone());
                        }
                    }
                    if names.is_empty() && !to_stdout {
                        if let Some(raw) = v["name"].as_str() {
                            let name = filament_transfer::safe_incoming_name(raw);
                            let part = dir.join(format!("{name}.part"));
                            if part.is_file() {
                                remove_part(part.as_path());
                                names.push(name);
                            }
                        }
                    }
                    for name in names {
                        log.critical(&log.paint(
                            Tone::Warn,
                            &format!("  {name}: the sender cancelled it ({reason}); its partial was removed"),
                        ));
                        sender_cancelled = Some(format!("{name}: {reason}"));
                    }
                }
                Some("file-end") => {
                    // Test hook (gate 18 standalone repro): drop the file-end
                    // control frame so a fully-received stream is stranded in
                    // by_sid, mirrors a sender whose PC tears down before the
                    // best-effort file-end is delivered.
                    if test_hooks::drop_file_end() {
                        continue;
                    }
                    if !admit_code_stream_event(
                        &conn,
                        &mut code_authority_cache,
                        recv_code_path,
                        recv_pake_done,
                        &pid,
                        &mut st.by_sid,
                        log.as_ref(),
                        CodeStreamEvent::FileEnd,
                    )
                    .await?
                    {
                        continue;
                    }
                    let sid = v["sid"].as_u64().unwrap_or(0) as u32;
                    // Exactly-once completion: the gate records end_seen and
                    // then checks inflight under SeqCst. If a writer drained
                    // the stream between those steps, this side claims the
                    // completion instead of both sides deferring forever.
                    let process_now = {
                        match st.by_sid.get_mut(&(pid.clone(), sid)) {
                            None => false, // unknown stream
                            Some(inc) => {
                                inc.ack_sid = sid;
                                inc.completion.file_end(&inc.inflight, &inc.end_seen)
                            }
                        }
                    };
                    if !process_now {
                        continue;
                    }
                    // No inflight writes: complete now, off the loop.
                    let Some(inc) = st.by_sid.remove(&(pid.clone(), sid)) else {
                        continue;
                    };
                    if to_stdout {
                        let sender = inc.sender.clone();
                        let (f, h) = (inc.file.clone(), host.clone());
                        let _ = crate::sim_rt::run_blocking(move || {
                            let _ = h.sync_received_file(&f);
                        })
                        .await;
                        stdout_delivered(&inc, &conn, &pid, sid, &report, &ports.env.delivery).await?;
                        st.completed += 1;
                        conn.note_completed_transfer(&pid, sender.as_deref());
                        continue;
                    }
                    let from = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                    start_completion(
                        st,
                        &recv_lane,
                        &pid,
                        sid,
                        inc,
                        from,
                        CompletionCtx {
                            dir: &dir,
                            output: &output,
                            daemon,
                            host: &host,
                            log: &log,
                            report: &report,
                            delivery: &ports.env.delivery,
                        },
                    );
                }
                _ => {}
            },
            Ev::MaybeComplete(pid, sid) => {
                // A background writer task finished and was the last inflight,
                // and end_seen was already set. Complete it (verify + delivery
                // ack), off the loop. Continuation is bound to the
                // code-authorized link; a completion with no link finishes
                // bytes already written.
                if !admit_code_stream_event(
                    &conn,
                    &mut code_authority_cache,
                    recv_code_path,
                    recv_pake_done,
                    &pid,
                    &mut st.by_sid,
                    log.as_ref(),
                    CodeStreamEvent::Completion,
                )
                .await?
                {
                    continue;
                }
                if let Some(inc) = st.by_sid.remove(&(pid.clone(), sid)) {
                    if to_stdout {
                        let sender = inc.sender.clone();
                        stdout_delivered(&inc, &conn, &pid, inc.ack_sid, &report, &ports.env.delivery).await?;
                        st.completed += 1;
                        conn.note_completed_transfer(&pid, sender.as_deref());
                        continue;
                    }
                    let from = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                    start_completion(
                        st,
                        &recv_lane,
                        &pid,
                        sid,
                        inc,
                        from,
                        CompletionCtx {
                            dir: &dir,
                            output: &output,
                            daemon,
                            host: &host,
                            log: &log,
                            report: &report,
                            delivery: &ports.env.delivery,
                        },
                    );
                }
            }
            Ev::Chunk(pid, sid, offset, data) => {
                // Continuation is bound to the code-authorized link.
                if !l2::is_l2_sid(sid)
                    && !admit_code_stream_event(
                        &conn,
                        &mut code_authority_cache,
                        recv_code_path,
                        recv_pake_done,
                        &pid,
                        &mut st.by_sid,
                        log.as_ref(),
                        CodeStreamEvent::Chunk,
                    )
                    .await?
                {
                    continue;
                }
                // L2 streams live in the HIGH half of the sid space, route them
                // to the tunnel mux, never the file-transfer table (the pure
                // high-bit prefix check keeps file send/recv byte-identical).
                // No serving-posture gate here: l2_enabled says whether WE
                // serve L2 opens, but inbound frames also carry replies to
                // streams WE opened (a plain-`up` daemon's warm pty open gets
                // its output dropped as "unknown sid" otherwise, and the
                // verify then misreports a granted session as refused). The
                // mux-map miss below still drops anything truly unknown.
                // A write to this file already failed: stop taking its bytes and
                // tell the sender why, now, instead of letting it stream the rest
                // into a disk that cannot hold it.
                let failed = if l2::is_l2_sid(sid) {
                    None
                } else {
                    st.by_sid
                        .get(&(pid.clone(), sid))
                        .and_then(|inc| inc.write_err.lock().unwrap().clone())
                };
                if let Some(wf) = failed {
                    if let Some(inc) = st.by_sid.remove(&(pid.clone(), sid)) {
                        let from = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                        st.verify_fails.remove(&inc.id);
                        let (fid, token, msg) = refuse_failed_write(
                            inc,
                            &dir,
                            &wf,
                            &from,
                            daemon,
                            &report,
                            log.as_ref(),
                            host.as_ref(),
                        );
                        if let Some(t) = conn.transport_of(&pid) {
                            let _ = t
                                .send_control(&protocol::refuse_msg(&fid, token, &msg))
                                .await;
                        }
                    }
                    continue;
                }
                if l2::is_l2_sid(sid) {
                    if let Some(mux) = l2_muxes.get(&pid) {
                        mux.on_frame(sid, data).await;
                    }
                } else if let Some(inc) = st.by_sid.get_mut(&(pid.clone(), sid)) {
                    // --- TRACE recv path ---
                    let trace = cfg!(feature = "debug-logs") && ports.env.trace_throughput;
                    let t_recv_start = if trace {
                        Some(filament_transport::clock::Instant::now())
                    } else {
                        None
                    };
                    // Determine the write position: absolute offset from the
                    // sender. Both QUIC and DataChannel now frame the offset.
                    // An offsetless frame is impossible under the new scheme.
                    let pos: u64 = match offset {
                        Some(off) => off,
                        None => {
                            dlog!(
                                "[recv] REFUSING offsetless chunk sid={sid}: transport must frame offset"
                            );
                            continue;
                        }
                    };
                    // The peer chose both the offset and the length. Nothing it
                    // writes may land past the size it offered (a sparse file of
                    // any size is otherwise one frame away), and the coverage
                    // list must stay bounded (every disjoint chunk adds a range).
                    if !chunk_fits_offer(pos, data.len(), inc.size)
                        || inc.ranges.lock().map(|r| r.len()).unwrap_or(usize::MAX)
                            >= MAX_RECV_RANGES
                    {
                        log.debug(&format!(
                            "  refusing chunk for sid {sid} from {pid}: {} bytes at {pos} is outside the offered {} bytes or too fragmented",
                            data.len(),
                            inc.size
                        ));
                        continue;
                    }
                    inc.inflight.fetch_add(1, Ordering::SeqCst);
                    let file = Arc::clone(&inc.file);
                    let stdout_sink = inc.stdout.clone();
                    let inflight = Arc::clone(&inc.inflight);
                    let end_seen = Arc::clone(&inc.end_seen);
                    let completion = Arc::clone(&inc.completion);
                    let ranges = Arc::clone(&inc.ranges);
                    let received = Arc::clone(&inc.received);
                    let write_err = Arc::clone(&inc.write_err);
                    let tx = tx.clone();
                    let pid_c = pid.clone();
                    let data_len = data.len();
                    let trace_inner = trace;
                    writer_tasks.spawn(pid.clone(), sid, move || {
                        // Own the inflight count before touching the sink: even
                        // a panic in the write path must decrement it, and, when
                        // this was the last writer, wake the event loop.
                        let _inflight = InflightGuard {
                            inflight,
                            end_seen,
                            completion,
                            tx,
                            write_err: Arc::clone(&write_err),
                            pid: pid_c,
                            sid,
                        };
                        let t_pwrite = if trace_inner {
                            Some(filament_transport::clock::Instant::now())
                        } else {
                            None
                        };
                        // `pwrite_at` reports how many iterations the write took;
                        // more than one means a genuine short write. It used to
                        // print that itself, which put terminal output inside the
                        // byte-writing primitive. The primitive returns the fact
                        // now and the decision to report it lives out here.
                        // `-o -` writes in order instead: stdout may be a pipe.
                        let wrote = match &stdout_sink {
                            Some(sink) => crate::recv::stdout_put(sink, pos, &data),
                            None => filament_transfer::pwrite_at(&file, &data, pos),
                        };
                        if let Err(e) = &wrote {
                            // Write failed: do NOT record coverage (leaves the gap),
                            // and record WHY, once. A full disk or a filesystem gone
                            // read-only fails every later write too, and the event
                            // loop turns this into a typed refusal instead of three
                            // re-fetches and a false "corrupt file" verdict.
                            {
                                let mut slot = write_err.lock().unwrap();
                                if slot.is_none() {
                                    *slot = Some(crate::recv::WriteFailure::from_io(e));
                                }
                            }
                            dlog!("[recv] pwrite_at FAILED at pos={pos} len={data_len}: {e}");
                        } else {
                            if let Ok(iters) = &wrote {
                                if *iters > 1 {
                                    dlog!(
                                        "[recv] short write: {iters} iterations for {data_len} bytes at {pos}"
                                    );
                                }
                            }
                            // Write succeeded: record coverage AFTER bytes landed.
                            let mut r = ranges.lock().unwrap();
                            let (_delta, total) = filament_transfer::record_range(&mut *r, pos, data_len);
                            drop(r);
                            // fetch_max, not store: writer tasks run concurrently, so
                            // a task that locked earlier (lower union total) can reach
                            // this line AFTER one that locked later (higher total). The
                            // union total is monotonic, so max() keeps `received` from
                            // regressing to a stale value (which would spuriously trip
                            // the `recvd < size` gate in verify_incoming). Serialized in
                            // the old event-loop path; this race is new to the writer.
                            received.fetch_max(total, Ordering::Relaxed);
                        }
                        let pwrite_us = t_pwrite.map(|t| t.elapsed().as_micros()).unwrap_or(0);
                        if trace_inner && pwrite_us > 1000 {
                            dlog!(
                                "[TRACE recv spawn_blocking] pos={} len={} pwrite={}us",
                                pos,
                                data_len,
                                pwrite_us
                            );
                        }
                    });
                    let recv_us = t_recv_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
                    if trace && recv_us > 500 {
                        dlog!(
                            "[TRACE recv Ev::Chunk] sid={} offset={:?} len={} dispatch={}us",
                            sid,
                            offset,
                            data_len,
                            recv_us
                        );
                    }
                    let r = inc.received.load(Ordering::Relaxed);
                    if r != inc.last_tick {
                        inc.bar.tick(r);
                        inc.last_tick = r;
                    }
                } else {
                    // Chunk arrived for unknown (pid, sid) - log instead of silently dropping.
                    // This happens during transport supersede or stall repair when old chunks
                    // arrive after the by_sid entry was removed.
                    log.debug(&format!(
                        "  dropping chunk for unknown sid {sid} from {pid} ({} bytes)",
                        data.len()
                    ));
                }
            }
            Ev::StdinLine(line) => {
                let ans = line.to_lowercase();
                if !st.pending.is_empty() {
                    // C22/C25: an open question owns stdin, but ONLY explicit
                    // answers count. An empty line (stray CR, idle Enter) used
                    // to default-decline an offer the user never saw; and any
                    // keypress within 300ms of the question appearing is a
                    // buffered stroke, not a decision.
                    if st.question_shown.elapsed() < Duration::from_millis(300) {
                        continue;
                    }
                    let mut answered = false;
                    if ans == "y" || ans == "yes" {
                        answered = true;
                        let (qpid, mut qv) = st.pending.pop_front().unwrap();
                        conn.present.clear_sticky();
                        qv.value["__consent"] = json!(ports.env.consent_token.clone());
                        let _ = tx.send(qv.into_event(&qpid)); // re-enter the offer path, consented
                    } else if ans == "n" || ans == "no" {
                        answered = true;
                        let (qpid, qv) = st.pending.pop_front().unwrap();
                        conn.present.clear_sticky();
                        let qname = filament_transfer::safe_incoming_name(
                            qv.value["name"].as_str().unwrap_or("file"),
                        );
                        note_refusal(
                            &report,
                            daemon,
                            &qname,
                            qv.value["size"].as_u64().unwrap_or(0),
                            "declined",
                            &format!("declined {qname}"),
                            RefusalClass::Denied,
                        );
                        log.say(&log.paint(
                            Tone::Dim,
                            &format!(
                                "  declined {}",
                                filament_transfer::safe_incoming_name(
                                    qv.value["name"].as_str().unwrap_or("file")
                                )
                            ),
                        ));
                        if let Some(t) = conn.transport_of(&qpid) {
                            let r = t
                                .send_control(&protocol::decline_msg(
                                    qv.value["id"].as_str().unwrap_or_default(),
                                ))
                                .await;
                            peer_step(daemon, &qpid, "decline", r, log.as_ref())?;
                        }
                    }
                    // show the next queued question (or re-show on gibberish)
                    if let Some((qpid, qv)) = st.pending.front() {
                        let s = conn.link(qpid).map(|l| l.name.clone()).unwrap_or_default();
                        let q = offer_question(
                            log.as_ref(),
                            &s,
                            qv.value["name"].as_str().unwrap_or("file"),
                            qv.value["size"].as_u64().unwrap_or(0),
                            paired,
                        );
                        if answered {
                            log.say(&q); // a NEW question fronted, permanent line (C25)
                            st.question_shown = Instant::now();
                        }
                        front_question(conn.present.as_ref(), log.as_ref(), &q, answered);
                    } else {
                        st.question_open
                            .store(false, std::sync::atomic::Ordering::Relaxed);
                    }
                } else if ans == "devices" {
                    // C29: session commands, `up` is a place you live in.
                    if devices.is_empty() {
                        log.say(&log.paint(
                            Tone::Dim,
                            "  no known devices yet, type a code or `pair` to add one",
                        ));
                    }
                    for (n, s) in &devices {
                        log.say(&format!(
                            "  {}  {}",
                            log.paint(Tone::Bold, n),
                            log.paint(
                                Tone::Dim,
                                &format!("(channel {})", &host.channel_of(s)[..12])
                            )
                        ));
                    }
                } else if let Some(n) = ans.strip_prefix("forget ") {
                    let n = n.trim();
                    if devices.iter().any(|(dn, _)| dn == n) {
                        // A typed command that fails is answered, never a
                        // reason to stop serving everyone else.
                        match ports.store.devices_remove(n) {
                            Ok(()) => {
                                devices.retain(|(dn, _)| dn != n);
                                log.say(&format!(
                                    "  {} forgot '{n}', it can no longer find this machine",
                                    log.paint(Tone::Ok, log.glyph_ok())
                                ));
                            }
                            Err(e) if daemon => log.say(&format!(
                                "  {} could not forget '{n}': {e:#}; still listening",
                                log.paint(Tone::Err, log.glyph_err())
                            )),
                            Err(e) => return Err(e),
                        }
                    } else {
                        log.say(&log.paint(
                            Tone::Dim,
                            &format!("  no device named '{n}' (try `devices`)"),
                        ));
                    }
                } else if daemon && (ans == "pair" || ans == "code" || regex_lite_code(&line)) {
                    // The console no longer pairs in-session: that ceremony
                    // was a v1 code plus a pair secret over a DataChannel the
                    // signaling server could MITM. `tunlion add` / `tunlion join` run the
                    // SPAKE2 ceremony, and the running daemon picks the new
                    // device up from the store.
                    log.say(&log.paint(
                        Tone::Dim,
                        "  to pair a device, run `tunlion add <device>` in another terminal (the other side runs `tunlion join <code>`)",
                    ));
                } else if ans == "pair" || ans == "code" {
                    sio.emit("pair-create", json!({})).await.ok();
                } else if regex_lite_code(&line) {
                    if claim_in_flight {
                        log.say(&log.paint(
                            Tone::Dim,
                            "  (a claim is already in flight, wait for it to resolve)",
                        ));
                    } else {
                        log.say(&format!("  claiming {}...", log.paint(Tone::Brand, &line)));
                        paired = true;
                        claim_in_flight = true;
                        // Same race #599 fixed for the `join` claimer: assert
                        // no room we are about to leave. A cadence `sync`
                        // naming the listening room, handled after the join of
                        // the matched room, would move us back out.
                        claim_held_room = sess.release_room_for_claim();
                        sio.emit("pair-claim", json!({ "code": line.to_lowercase() }))
                            .await
                            .ok();
                    }
                } else if !line.is_empty() {
                    log.say(&log.paint(
                        Tone::Dim,
                        "  (type a code like brave-otter-123 to claim it · `pair` · `devices` · `forget <name>`)",
                    ));
                }
            }
            Ev::Interrupted => {
                stop.cancel();
                // Let the supervisor drop this future, then run the SAME
                // cleanup epilogue as ordinary return and setup failure.
                return std::future::pending().await;
            }
            // P0 (GAP-1): the inbound transfer stalled (zero bytes, link alive).
            // The receiver participates in the SYMMETRIC direct-QUIC repair: it
            // re-arms its own direct dial so the fresh authenticated connection
            // can form. The `.part` stays on disk; the sender re-offers
            // resume:true on the new transport, so the file continues from its
            // saved offset (no restart-from-zero). For a WebRTC link the repair
            // is the impolite-side ICE-restart inside correct_stall.
            Ev::TransferStalled(pid, idle_ms) => {
                // DEBUG, resilience internal (inbound stall detection).
                log.debug(&log.paint(
                    Tone::Warn,
                    &format!("  inbound stall: {idle_ms}ms with no data from peer, repairing link"),
                ));
                // P0 partial-preservation: flush THIS peer's in-flight partials
                // to their `.part` on disk and release the in-memory handles, so
                // the C23 "already receiving" guard doesn't reject the sender's
                // resume-offer on the FRESH repair link. The `.part` + `.meta`
                // stay on disk; the resume re-opens them from the saved offset
                // (no restart-from-zero). Only this peer's streams are dropped,
                // other links keep flowing.
                let stale: Vec<(String, u32)> = st
                    .by_sid
                    .keys()
                    .filter(|(p, _)| *p == pid)
                    .cloned()
                    .collect();
                for key in stale {
                    if let Some(inc) = st.by_sid.remove(&key) {
                        log.debug(&format!(
                            "{}: parked at {} for resume",
                            inc.name,
                            crate::present::human(inc.received.load(Ordering::Relaxed))
                        ));
                        st.park(&host, inc);
                    }
                }
                match conn.correct_stall(&pid).await {
                    // Receiver has nothing to re-offer; the sender owns the offer.
                    // Rung (a) is a no-op here, wait for the sender's re-offer.
                    Rung::Resume => {}
                    Rung::Repaired => {}
                    // Rung (d) P1: the receiver re-established over the TURN relay
                    // (relay-only ICE), preserving its `.part`. The sender re-offers
                    // resume:true on the fresh relay link, the file continues from
                    // its saved offset. Nothing to do here.
                    Rung::Relayed => {}
                    // Direct rungs spent AND relay forbidden / already on relay:
                    // failed CLEANLY, partial kept on disk (message already shown).
                    Rung::Exhausted => {}
                }
            }
            // Losing the sender is only an ERROR when nothing completed,
            // after a successful transfer it's just closure (the quiet-exit
            // prints the same `done (N files).` the peer-left path would).
            Ev::Stuck(pid, generation) => {
                // Bug 5: repeated stuck before ANY byte arrived → hint at the
                // single-host mDNS wedge once.
                if !st.ever_received {
                    stuck_while_connecting += 1;
                    if stuck_while_connecting >= 2 {
                        ports.daemon.maybe_hint_local_wedge(&mut wedge_hint_shown);
                    }
                }
                if conn
                    .on_stuck(&pid, generation, "stuck while connecting")
                    .await?
                    && paired
                    && !keep_open
                {
                    // G-k: the dropped link may have delivered every byte but
                    // lost its file-end, finalize before deciding it's fatal.
                    let swept = sweep_completed_streams(
                        st,
                        &recv_lane,
                        &conn,
                        to_stdout,
                        CompletionCtx {
                            dir: &dir,
                            output: &output,
                            daemon,
                            host: &host,
                            log: &log,
                            report: &report,
                            delivery: &ports.env.delivery,
                        },
                    )
                    .await?;
                    for name in swept {
                        conn.note_warm_use(&name);
                    }
                    // A completion still running decides: answered with
                    // nothing stored, the receive fails then (see
                    // `sender_exhausted`).
                    if st.completed == 0 && !st.completing.is_empty() {
                        sender_exhausted = true;
                    }
                    if st.completed == 0 && st.completing.is_empty() {
                        bail!(crate::recv::transfer_truth::sender_gone_message(
                            &format!(
                                "the sender is unreachable: the connection to it failed {MAX_ATTEMPTS} times"
                            ),
                            &crate::recv::transfer_truth::kept_partials(&session_parts),
                            &dir,
                            code_claimed,
                        ));
                    }
                }
            }
            // RetryLink: the stuck-link ladder's scheduled retry came due (the
            // backoff runs on a timer task, never on this loop). Its exhausted
            // outcome is the same as a lost link's, so it shares the handling.
            ev @ (Ev::GraceExpired(..) | Ev::RetryLink(..)) => {
                let exhausted = match ev {
                    Ev::GraceExpired(pid, generation) => {
                        conn.on_stuck(&pid, generation, "lost").await?
                    }
                    Ev::RetryLink(pid, generation) => conn.on_retry_due(&pid, generation).await?,
                    _ => false,
                };
                if exhausted && paired && !keep_open {
                    let swept = sweep_completed_streams(
                        st,
                        &recv_lane,
                        &conn,
                        to_stdout,
                        CompletionCtx {
                            dir: &dir,
                            output: &output,
                            daemon,
                            host: &host,
                            log: &log,
                            report: &report,
                            delivery: &ports.env.delivery,
                        },
                    )
                    .await?;
                    for name in swept {
                        conn.note_warm_use(&name);
                    }
                    // A completion still running decides: answered with
                    // nothing stored, the receive fails then (see
                    // `sender_exhausted`).
                    if st.completed == 0 && !st.completing.is_empty() {
                        sender_exhausted = true;
                    }
                    if st.completed == 0 && st.completing.is_empty() {
                        bail!(crate::recv::transfer_truth::sender_gone_message(
                            &format!(
                                "the sender is unreachable: the connection to it failed {MAX_ATTEMPTS} times"
                            ),
                            &crate::recv::transfer_truth::kept_partials(&session_parts),
                            &dir,
                            code_claimed,
                        ));
                    }
                }
            }
            Ev::PcState(pid, s) => {
                // L2: a dead/closed link must abort every tunnel stream it
                // carried so no pump hangs on a peer that's gone (design §3.5).
                if l2_enabled && (s == "failed" || s == "closed" || s == "disconnected") {
                    // A peer id can have multiple racing candidates (direct
                    // QUIC and WebRTC). State from a losing candidate must not
                    // tear down the mux riding the selected, still-live path.
                    let selected_transport_dead = l2_muxes
                        .get(&pid)
                        .is_some_and(|mux| !mux.transport().is_alive());
                    if selected_transport_dead {
                        // No drop here: the transport is already dead, so a
                        // parked write has errored; the join is still bounded.
                        sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                        if let Some(mux) = l2_muxes.remove(&pid) {
                            mux.shutdown_all().await;
                        }
                    }
                    // #4: a genuinely DEAD link (failed/closed) DETACHES its PTY
                    // sessions, it does NOT kill them. The shell keeps running and
                    // buffering output; a reconnect with the same session id
                    // reattaches and replays. We deliberately skip `disconnected`:
                    // that is usually a transient ICE blip the SAME data channel
                    // rides out (no new pty-open follows), so detaching there would
                    // wedge a still-working session. The detached-idle / lifetime
                    // caps in the session task reap a session nobody returns to.
                    if selected_transport_dead
                        && (s == "failed" || s == "closed")
                        && !pty_bindings.is_empty()
                    {
                        #[cfg(feature = "pty-server")]
                        crate::recv::servers::shell::detach_link_ptys(
                            &ports,
                            &pid,
                            &mut pty_bindings,
                        )
                        .await;
                    }
                }
                conn.on_pc_state(&pid, &s).await;
            }
            Ev::PeerLeft(v) => {
                // Test hook (gate 18): peer-left delivery is best-effort in the
                // real world; this simulates the loss deterministically so the
                // quiet-exit fallback (G-k) can be exercised. SIGSTOP can't do
                // it, engine.io's ping timeout reaps a frozen client in ~30s
                // and the legit peer-left wins the race.
                if test_hooks::drop_peer_left() {
                    continue;
                }
                let gone = v["id"]
                    .as_str()
                    .and_then(|p| conn.link(p))
                    .map(|l| l.name.clone());
                let left_pid = v["id"].as_str().unwrap_or_default().to_string();
                let left_mid_transfer = st.by_sid.keys().any(|(p, _)| *p == left_pid);
                if conn.on_peer_left(&v) {
                    let secs = conn.rejoin.rejoin_window.as_secs();
                    if !st.streams_idle() {
                        // Keep partials writable-but-parked; resume comes via
                        // rejoin (C6) or a later re-offer against the .part.
                        log.say(&log.paint(
                            Tone::Dim,
                            &format!("  sender disconnected mid-transfer, waiting up to {secs}s"),
                        ));
                        st.park_all(&host);
                    } else if st.completed > 0 && !keep_open {
                        log.say(&format!(
                            "done ({} file{}).",
                            st.completed,
                            if st.completed == 1 { "" } else { "s" }
                        ));
                        let _ = sio.disconnect().await;
                        return Ok(());
                    } else if paired && !keep_open {
                        // C21: NOT fatal, a phone opening its file picker
                        // suspends the whole tab and drops the socket. Hold
                        // the line; their client rejoins on refocus.
                        let gid = v["id"].as_str().unwrap_or_default();
                        let n = gone.unwrap_or_else(|| "sender".into());
                        log.say(&conn.roster(
                            gid,
                            "●",
                            Tone::Warn,
                            &format!(
                                "stepped away, holding the line up to {secs}s (Ctrl-C to stop)"
                            ),
                            &n,
                        ));
                    } else {
                        conn.rejoin.waiting_rejoin = None; // open listener: keep going
                        let gid = v["id"].as_str().unwrap_or_default();
                        match gone {
                            Some(n) => log.say(&conn.roster(
                                gid,
                                "○",
                                Tone::Dim,
                                "left, still listening",
                                &n,
                            )),
                            None => log.say(&log.paint(Tone::Dim, "  peer left, still listening")),
                        }
                    }
                }
                // The sender of a one-shot receive left mid-transfer and its link
                // is gone, but it was not the ACTIVE link, so no rejoin window
                // opened and nothing bounded the wait: the receive then sat
                // through the whole reconnect ladder against a dead process (a
                // SIGKILLed sender measured ~96 s) before giving up. Open the
                // same bounded window the active case gets.
                if !daemon
                    && paired
                    && !keep_open
                    && left_mid_transfer
                    && !conn.links.contains_key(&left_pid)
                    && conn.rejoin.waiting_rejoin.is_none()
                {
                    conn.rejoin.rejoin_window = host.rejoin_unwarned();
                    conn.rejoin.waiting_rejoin = Some(Instant::now());
                    log.say(&log.paint(
                        Tone::Dim,
                        &format!(
                            "  sender disconnected mid-transfer, waiting up to {}s",
                            conn.rejoin.rejoin_window.as_secs()
                        ),
                    ));
                    st.park_all(&host);
                }
            }
            _ => {}
        }
    }
}

/// The shared cancellation error.
pub fn cancelled() -> anyhow::Error {
    anyhow::anyhow!("cancelled")
}

fn link_nonce() -> Vec<u8> {
    hex::decode(fresh_secret()).unwrap_or_else(|_| fresh_secret().into_bytes())
}

const OVERLAY_DIAL_BOUND: Duration = Duration::from_secs(3);
const OVERLAY_DIAL_TIMED_OUT: &str = "overlay dial timed out";
const OVERLAY_TARGET_CLOSED: &str =
    "overlay dial refused: nothing is listening behind the exposed port there";
const OVERLAY_SETTLE_MAX: Duration = Duration::from_millis(1500);

fn overlay_settle_window(handshake: Duration) -> Duration {
    (handshake * 2 + Duration::from_millis(150))
        .clamp(Duration::from_millis(250), OVERLAY_SETTLE_MAX)
}

// ---- pure helpers moved with the loop ----

/// Quote a value for a replayed command line.
pub fn command_arg(value: &str) -> String {
    if value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "-._/:".contains(character))
    {
        return value.to_string();
    }
    #[cfg(windows)]
    {
        return format!("\"{}\"", value.replace('"', "\\\""));
    }
    #[cfg(not(windows))]
    {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

async fn link_fingerprints(conn: &Conn, pid: &str) -> Option<(String, String)> {
    let peer = conn.link(pid)?.peer.clone()?;
    peer.fingerprints().await
}

fn nonce_binding(
    t: &Arc<dyn Transport>,
    fps: Option<&(String, String)>,
    nonce: &[u8],
) -> Option<Vec<u8>> {
    if t.as_any().is::<net::DataChannelTransport>() {
        let (a, b) = fps?;
        Some(dtls_channel_binding(a, b, nonce))
    } else {
        Some(nonce.to_vec())
    }
}

/// The binding an OUTGOING `fleet-hello` or `l3-announce` is signed over: the
/// exporter, or the nonce held in the peer-nonce map for this link (CONTRACT.md:
/// the signer uses the peer's challenge, the verifier its own). That map only
/// receives nonces `fleet_bind::accept_peer_nonce` kept, never one we issued.
/// Every signing call site takes its binding from here, bound to a variable
/// named `sign_cb`; the `signing_call_sites` tests hold the call sites to that.
fn signing_binding(
    t: &Arc<dyn Transport>,
    pid: &str,
    theirs: &HashMap<String, Vec<u8>>,
    fps: Option<&(String, String)>,
) -> Option<Vec<u8>> {
    t.channel_binding()
        .or_else(|| theirs.get(pid).and_then(|n| nonce_binding(t, fps, n)))
}

/// How often the unverified watchdog may speak: once per link, after this long.
const FLEET_UNVERIFIED_SAY_SECS: u64 = 20;
/// How long one fleet direct arm per peer is allowed to stand before the next
/// arm site may start another attempt for that peer.
const FLEET_ARM_COOLDOWN: Duration = Duration::from_secs(5);

/// The first 8 hex characters of a binding nonce. Nonces travel in the clear,
/// so a prefix is safe to log; it lets two daemons' lines be matched up.
fn nonce_prefix(nonce: &[u8]) -> String {
    hex::encode(nonce).chars().take(8).collect()
}

/// What a hello on this transport is bound to: the transport's own exporter,
/// or (a DataChannel) the DTLS fingerprint pair plus a nonce.
fn cb_kind(t: &Arc<dyn Transport>) -> &'static str {
    if t.channel_binding().is_some() {
        "exporter"
    } else {
        "dtls"
    }
}

/// The trace file stops growing at this size, after one final marker line.
const FLEET_TRACE_CAP: u64 = 4 * 1024 * 1024;

fn fleet_trace_append(sink: Option<&Path>, line: &str) {
    use std::io::Write as _;
    let Some(path) = sink else { return };
    let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if len >= FLEET_TRACE_CAP {
        return;
    }
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut record = format!("t_ms={ms} {line}\n");
    if len + record.len() as u64 >= FLEET_TRACE_CAP {
        record = format!("t_ms={ms} trace truncated at {FLEET_TRACE_CAP} bytes\n");
    }
    // One append-mode write per record, so concurrent writers cannot interleave
    // within a line.
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(record.as_bytes());
    }
}

/// One fleet establishment transition, with stable tokens:
/// `fleet pid=<pid> gen=<n> src=<id> step=<step> reason=<..> cb=<..> dev=<..>`.
/// INFO on a daemon (where the gates and an operator read it), debug for a
/// one-shot. `dev` is a device-key prefix (16 hex), `none` when unknown.
#[allow(clippy::too_many_arguments)]
fn fleet_step(
    log: &dyn LogSink,
    info: bool,
    sink: Option<&Path>,
    conn: &Conn,
    pid: &str,
    step: &str,
    reason: &str,
    cb: &str,
    dev: &str,
) {
    let (generation, src) = conn
        .link(pid)
        .map(|l| (l.generation.to_string(), format!("{:?}", l.source)))
        .unwrap_or_else(|| ("none".into(), "none".into()));
    let line = format!(
        "fleet pid={pid} gen={generation} src={src} step={step} reason={reason} cb={cb} dev={dev}"
    );
    if info {
        log.say(&line);
    } else {
        log.debug(&line);
    }
    fleet_trace_append(sink, &line);
}

/// One fleet-hello binding record (`fhello-bind`) or verdict (`fhello-verdict`).
/// Always at debug; also appended, with a wall-clock millisecond stamp, to the
/// file named by `TUNLION_FLEET_HELLO_TRACE` when set, so a gate can print the
/// owner's decisions on failure without raising the whole daemon's verbosity.
/// Best effort: a write that fails is dropped, never surfaced as an error.
/// A durable store write a peer's message asked for, finished off the loop,
/// with what the loop still has to do about it.
enum StoreDone {
    /// A fleet sibling with no record was indexed (`devices_upsert_atomic`).
    /// The loop binds the link to the stored name if the link is still the
    /// one whose certificate named it.
    #[cfg(feature = "fleet")]
    FleetIndexed {
        pid: String,
        generation: u32,
        device_pub: [u8; 32],
        shown: String,
        result: std::result::Result<String, String>,
    },
    /// A relayed `fleet-policy` was merged: how many ops were new.
    PolicyMerged { pid: String, new_ops: usize },
    /// A local discovery hello was checked against the paired devices and,
    /// for one, its addresses stored (`LanService::learn`).
    LanLearned { pid: String, name: String, paired: bool, learned: bool },
    /// A verified `depart` lapsed the record it names (if any).
    Departed { pid: String, name: Option<String> },
    /// Owner side of a certificate renewal: decided and, when renewed,
    /// stored. The loop answers the requester only now, after the write.
    CertRenewed {
        pid: String,
        device_pub: [u8; 32],
        outcome: CertRenewal,
    },
    /// Requesting side: a renewal ack was judged and, if accepted, written
    /// as this device's certificate record.
    CertAdopted,
    /// A verified `identity-expose` was recorded (provisional identity
    /// record, first-identity pin). The loop marks the link proven only now,
    /// after the write, and only while the challenge it answered (`nonce`)
    /// is still the one held for the link.
    IdentityExposed {
        pid: String,
        nonce: Option<[u8; 32]>,
        cert: identity::DeviceCert,
        petname: String,
        record: ExposeRecord,
    },
    /// The completion sweep finalized a stream whose sender left before
    /// `file-end` (`finalize_incoming`): whether it was stored.
    Swept {
        pid: String,
        sid: u32,
        sender: Option<String>,
        placed: Result<bool>,
    },
    /// A pushed roster was judged and, if newer, stored. `Ok(true)` means it
    /// was accepted; the loop sweeps revocations and re-drives the fleet
    /// hellos that waited for a roster listing them.
    RosterStored { epoch: u64, result: std::result::Result<bool, String> },
    /// A receive completion ran (`start_completion`). The loop answers the
    /// sender only now: the delivery-ack after the durable write, the
    /// whole-file check and the rename; a refusal or a re-fetch otherwise.
    RecvCompleted {
        pid: String,
        sid: u32,
        ack_sid: u32,
        id: String,
        sender: Option<String>,
        outcome: Completion,
    },
}

/// What a receive completion came to (`run_completion`).
enum Completion {
    /// A write had already failed: the partial was dropped, and this is the
    /// typed refusal for the sender (`refuse_failed_write`).
    Refused { fid: String, token: &'static str, msg: String },
    /// The whole-file digest matched and the file was stored.
    Verified { name: String },
    /// No digest was offered; the file was stored by size (no ack).
    Unverified,
    /// Stored by an earlier completion of the same stream (duplicate).
    NotPlaced,
    /// The digest is still wrong after `MAX_VERIFY_FAILS` re-fetches: the
    /// partial is kept and the transfer fails.
    GaveUp { name: String },
    /// The digest did not match: re-fetch from `req_offset` (0 when the
    /// bytes were corrupt). The stream goes back into `by_sid`.
    Refetch { inc: Box<IncomingFile>, req_offset: u64, restart_from_zero: bool },
    /// Placing the file failed; the loop fails as it did when this ran inline.
    Failed(anyhow::Error),
}

/// Peer-triggered store writes, run OFF the event loop.
///
/// Each of these writes is a locked read-modify-write of devices.json with an
/// fsync. Run inline in a handler, it held the daemon loop for as long as the
/// disk took (the class #768 fixed for the periodic writes). The writes run in
/// arrival order, one after another, on one writer task that hands each to a
/// blocking thread; the result lands in `done` and the loop is woken to act
/// on it. The write itself is unchanged, fsync included; only the loop no
/// longer waits for it.
///
/// The same lane, a second instance, runs receive completions
/// (`start_completion`): those are async jobs that hand their blocking steps
/// to blocking threads themselves. A completion hashes a whole file, so it
/// has its own lane and never holds up a store write.
struct StoreLane {
    jobs: mpsc::UnboundedSender<LaneJob>,
    done: Arc<std::sync::Mutex<Vec<StoreDone>>>,
}

/// One lane job. `None` is a job that panicked: nothing to apply.
type LaneJob = std::pin::Pin<Box<dyn std::future::Future<Output = Option<StoreDone>> + Send>>;

impl StoreLane {
    fn start(wake: mpsc::UnboundedSender<Ev>) -> Self {
        let (jobs, mut rx) = mpsc::unbounded_channel::<LaneJob>();
        let done: Arc<std::sync::Mutex<Vec<StoreDone>>> = Default::default();
        let out = done.clone();
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                if let Some(d) = job.await {
                    out.lock().unwrap_or_else(|e| e.into_inner()).push(d);
                    // Any event ends the loop's wait; this one means nothing
                    // else (see Ev::BuildWake).
                    let _ = wake.send(Ev::BuildWake);
                }
            }
        });
        Self { jobs, done }
    }

    fn write(&self, job: impl FnOnce() -> StoreDone + Send + 'static) {
        let _ = self
            .jobs
            .send(Box::pin(async move { crate::sim_rt::run_blocking(job).await.ok() }));
    }

    /// Queue an async job. It runs as its own task, so a panic in it is
    /// contained (the job yields nothing) and the lane goes on.
    fn run(&self, job: impl std::future::Future<Output = StoreDone> + Send + 'static) {
        let _ = self
            .jobs
            .send(Box::pin(async move { tokio::spawn(job).await.ok() }));
    }

    fn take_done(&self) -> Vec<StoreDone> {
        std::mem::take(&mut *self.done.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

fn fleet_hello_note(log: &dyn LogSink, sink: Option<&Path>, line: &str) {
    log.debug(line);
    fleet_trace_append(sink, line);
}

/// The inputs a fleet-hello verdict rested on, in one line: whether the
/// transport supplied an exporter binding, whether our own l3 nonce (the only
/// other source `in_binding` reads) was present, the DTLS fingerprint pair it
/// was combined with, the transport source and how many source changes have
/// cleared this pid's nonce maps, and the name and device key the hello CLAIMS
/// (unverified until the verdict says otherwise).
#[cfg(feature = "fleet")]
#[allow(clippy::too_many_arguments)]
fn fleet_hello_context(
    pid: &str,
    t: Option<&Arc<dyn Transport>>,
    cb: bool,
    ours_nonce: bool,
    theirs_nonce: bool,
    fps: Option<&(String, String)>,
    source: Option<net::SourceId>,
    resets: u32,
    v: &Value,
) -> String {
    let exporter = t.is_some_and(|t| t.channel_binding().is_some());
    let dc = t.is_some_and(|t| t.as_any().is::<net::DataChannelTransport>());
    let cb_from = match (cb, exporter) {
        (false, _) => "none",
        (true, true) => "exporter",
        (true, false) => "ours-l3-nonce",
    };
    let short = |s: &str| s.chars().take(23).collect::<String>();
    let fps = fps
        .map(|(mine, theirs)| format!("{}/{}", short(mine), short(theirs)))
        .unwrap_or_else(|| "none".into());
    let claimed: String = v["name"].as_str().unwrap_or("").chars().take(64).collect();
    let claimed_dev = identity::DeviceCert::from_json(&v["cert"])
        .map(|c| hex::encode(c.device_pub))
        .unwrap_or_else(|| "none".into());
    format!(
        "pid={pid} transport={} cb={cb_from} dc={dc} ours_nonce={ours_nonce} theirs_nonce={theirs_nonce} fps={fps} source={source:?} resets={resets} claimed={claimed:?} claimed_dev={claimed_dev}",
        t.is_some()
    )
}

fn in_binding(
    t: &Arc<dyn Transport>,
    pid: &str,
    ours: &HashMap<String, Vec<u8>>,
    fps: Option<&(String, String)>,
) -> Option<Vec<u8>> {
    t.channel_binding()
        .or_else(|| ours.get(pid).and_then(|n| nonce_binding(t, fps, n)))
}

fn dtls_channel_binding(fp_a: &str, fp_b: &str, nonce: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    const LABEL: &[u8] = b"filament/dtls-link-binding/v1\0";
    let a = fp_a.trim().to_ascii_uppercase();
    let b = fp_b.trim().to_ascii_uppercase();
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut h = Sha256::new();
    h.update(LABEL);
    h.update((lo.len() as u32).to_be_bytes());
    h.update(lo.as_bytes());
    h.update((hi.len() as u32).to_be_bytes());
    h.update(hi.as_bytes());
    h.update(nonce);
    h.finalize().to_vec()
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        k[..32].copy_from_slice(&h.finalize());
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(inner.finalize());
    hex::encode(outer.finalize())
}

pub fn proof_for(
    secret: &str,
    prover_uid: &str,
    a_uid: &str,
    b_uid: &str,
    fp1: &str,
    fp2: &str,
) -> String {
    let (lo, hi) = if a_uid < b_uid {
        (a_uid, b_uid)
    } else {
        (b_uid, a_uid)
    };
    let (f_lo, f_hi) = if fp1 < fp2 { (fp1, fp2) } else { (fp2, fp1) };
    hmac_sha256(
        secret.as_bytes(),
        format!("filament-proof2:{prover_uid}|{lo}|{hi}|{f_lo}|{f_hi}").as_bytes(),
    )
}

pub fn offer_question(
    log: &dyn LogSink,
    sender: &str,
    name: &str,
    size: u64,
    paired: bool,
) -> String {
    let sender = if sender.is_empty() {
        "unknown peer"
    } else {
        sender
    };
    let name = filament_transfer::safe_incoming_name(name);
    let hint = if paired { " [paired]" } else { "" };
    format!(
        "  {}{} offers {} ({}), accept? [y/N] ",
        log.paint(Tone::Bold, sender),
        hint,
        name,
        crate::present::human(size)
    )
}

fn regex_lite_code(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 3
        && parts[0].chars().all(|c| c.is_ascii_lowercase())
        && parts[1].chars().all(|c| c.is_ascii_lowercase())
        && !parts[0].is_empty()
        && !parts[1].is_empty()
        && parts[2].len() >= 2
        && parts[2].chars().all(|c| c.is_ascii_digit())
}
/// `receive -o -`: the sender said the stream ended. Every byte written in
/// order and the digest of what was written matching the offered one is a
/// delivery like a file's, and is acked the same way, so the sender can report
/// it verified. Anything else ends the receive with the reason: the bytes are
/// already out and stdout cannot be rewound to re-fetch them.
async fn stdout_delivered(
    inc: &IncomingFile,
    conn: &Conn,
    pid: &str,
    sid: u32,
    report: &RecvReport,
    delivery: &Arc<std::sync::Mutex<HashMap<String, crate::recv::ports::DeliveredFile>>>,
) -> Result<()> {
    let Some(sink) = &inc.stdout else {
        return Ok(());
    };
    let (verdict, written) = {
        let s = sink
            .lock()
            .map_err(|_| anyhow::anyhow!("the stdout writer for {} failed", inc.name))?;
        (s.verdict(inc.size, inc.full.as_deref()), s.written())
    };
    if let Err(why) = verdict {
        bail!("{}: {why}", inc.name);
    }
    inc.bar.done(written);
    report.note_stored(&inc.name, written, inc.full.as_deref(), "-");
    // A retry of this transfer (its ack lost across a rebuilt link) is then
    // re-acked by the offer path instead of opening a fresh sink that would
    // write the whole file to stdout a second time.
    if let Ok(mut m) = delivery.lock() {
        m.insert(
            inc.id.clone(),
            crate::recv::ports::DeliveredFile {
                name: inc.name.clone(),
                size: inc.size,
                full: inc.full.clone(),
                stored_name: "-".to_string(),
            },
        );
    }
    if inc.full.is_some() {
        if let Some(t) = conn.transport_of(pid) {
            let _ = t
                .send_control(&protocol::delivery_ack_msg(&inc.id, sid))
                .await;
            let _ = t.flush().await;
        }
    }
    Ok(())
}

/// Finalize streams whose bytes are complete but whose sender left before
/// `file-end` (`files::take_swept_streams`). The finalize (fsync, rename,
/// record) runs on the receive lane, OFF the loop; each stream is held in
/// `completing` until it is answered (`StoreDone::Swept`), so the one-shot
/// exits wait for it. `-o -` keeps its inline path: it is one-shot only.
///
/// Returns the senders whose stdout transfer completed here.
async fn sweep_completed_streams(
    st: &mut RecvState,
    lane: &StoreLane,
    conn: &Conn,
    to_stdout: bool,
    cx: CompletionCtx<'_>,
) -> Result<Vec<String>> {
    let mut senders: Vec<String> = Vec::new();
    for ((pid, sid), inc) in crate::recv::files::take_swept_streams(&mut st.by_sid, conn) {
        if to_stdout {
            crate::recv::files::finish_swept_stdout(cx.host, &inc).await?;
            st.completed += 1;
            senders.extend(inc.sender.clone());
            continue;
        }
        cx.log.say(&cx.log.paint(
            Tone::Dim,
            &format!(
                "  ({} fully received, sender left before file-end; finalizing)",
                inc.name
            ),
        ));
        // `-o NAME` names the first file stored, as in `start_completion`.
        let rename_to = if st.completed == 0 && st.completing.is_empty() {
            cx.output.clone()
        } else {
            None
        };
        st.completing.insert(
            (pid.clone(), sid),
            CompletionInFlight { id: inc.id.clone(), reoffers: Vec::new() },
        );
        let sender = inc.sender.clone();
        let (host, log, report, delivery) =
            (cx.host.clone(), cx.log.clone(), cx.report.clone(), cx.delivery.clone());
        let (dir, daemon) = (cx.dir.to_path_buf(), cx.daemon);
        lane.run(async move {
            let placed = crate::recv::files::finalize_incoming(
                &host,
                log.as_ref(),
                inc,
                &dir,
                rename_to.as_deref(),
                daemon,
                "",
                &report,
                &delivery,
            )
            .await;
            StoreDone::Swept { pid, sid, sender, placed }
        });
    }
    Ok(senders)
}

/// The invocation-wide inputs of a receive completion.
struct CompletionCtx<'a> {
    dir: &'a Path,
    output: &'a Option<String>,
    daemon: bool,
    host: &'a Arc<dyn HostServices>,
    log: &'a Arc<dyn LogSink>,
    report: &'a RecvReport,
    delivery: &'a Arc<std::sync::Mutex<HashMap<String, crate::recv::ports::DeliveredFile>>>,
}

/// Queue the completion of stream (`pid`, `sid`), whose bytes have all
/// arrived, on the receive lane. The stream has left `by_sid`; it is held in
/// `completing` until the result is applied (`StoreDone::RecvCompleted`), so
/// the one-shot exits, which wait for an empty table, wait for it too. The
/// lane runs completions one at a time in the order queued.
fn start_completion(
    st: &mut RecvState,
    lane: &StoreLane,
    pid: &str,
    sid: u32,
    inc: IncomingFile,
    from: String,
    cx: CompletionCtx<'_>,
) {
    let id = inc.id.clone();
    let ack_sid = inc.ack_sid;
    let sender = inc.sender.clone();
    // `-o NAME` names the first file stored: the first one queued while
    // nothing is stored or completing.
    let rename_to = if st.completed == 0 && st.completing.is_empty() {
        cx.output.clone()
    } else {
        None
    };
    let prior_fails = st.verify_fails.get(&id).copied().unwrap_or(0);
    st.completing.insert(
        (pid.to_string(), sid),
        CompletionInFlight { id: id.clone(), reoffers: Vec::new() },
    );
    let job = CompletionJob {
        inc,
        dir: cx.dir.to_path_buf(),
        rename_to,
        from,
        daemon: cx.daemon,
        prior_fails,
        host: cx.host.clone(),
        log: cx.log.clone(),
        report: cx.report.clone(),
        delivery: cx.delivery.clone(),
    };
    let pid = pid.to_string();
    lane.run(async move {
        let outcome = run_completion(job).await;
        StoreDone::RecvCompleted { pid, sid, ack_sid, id, sender, outcome }
    });
}

/// Everything a receive completion needs, owned, so it can run off the loop.
struct CompletionJob {
    inc: IncomingFile,
    dir: PathBuf,
    rename_to: Option<String>,
    from: String,
    daemon: bool,
    /// Failed whole-file checks of this transfer so far (`verify_fails`).
    prior_fails: u32,
    host: Arc<dyn HostServices>,
    log: Arc<dyn LogSink>,
    report: RecvReport,
    delivery: Arc<std::sync::Mutex<HashMap<String, crate::recv::ports::DeliveredFile>>>,
}

/// The disk side of a receive completion, run on the receive lane, never on
/// the loop: the fsync, the whole-file check, and the rename and record (or
/// the refusal, or the reset for a re-fetch). It decides exactly what the
/// inline handler decided; the loop only sends the answer.
async fn run_completion(job: CompletionJob) -> Completion {
    let CompletionJob { mut inc, dir, rename_to, from, daemon, prior_fails, host, log, report, delivery } = job;
    let (f, h) = (inc.file.clone(), host.clone());
    let _ = crate::sim_rt::run_blocking(move || {
        let _ = h.sync_received_file(&f);
    })
    .await;
    // A write already failed (disk full, read-only): that is the answer, not
    // a checksum mismatch to re-fetch three times.
    let failed = inc.write_err.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(wf) = failed {
        let (fid, token, msg) =
            refuse_failed_write(inc, &dir, &wf, &from, daemon, &report, log.as_ref(), host.as_ref());
        return Completion::Refused { fid, token, msg };
    }
    let verified = inc.full.is_some();
    if verified {
        if let protocol::VerifyResult::Mismatch { restart_from_zero } =
            crate::recv::verify_incoming(&inc).await
        {
            if prior_fails + 1 > MAX_VERIFY_FAILS {
                return Completion::GaveUp { name: inc.name.clone() };
            }
            let mut req_offset = inc.received.load(Ordering::Relaxed);
            if restart_from_zero {
                let _ = crate::recv::safe_create_part(&inc.part_path).await;
                if let Ok(f) = crate::recv::safe_resume_part(&inc.part_path).await {
                    inc.file = Arc::new(f.into_std().await);
                }
                inc.received.store(0, Ordering::Relaxed);
                inc.ranges.lock().unwrap_or_else(|e| e.into_inner()).clear();
                req_offset = 0;
            }
            let (f, h) = (inc.file.clone(), host.clone());
            let _ = crate::sim_rt::run_blocking(move || {
                let _ = h.sync_received_file(&f);
            })
            .await;
            return Completion::Refetch { inc: Box::new(inc), req_offset, restart_from_zero };
        }
    }
    let name = inc.name.clone();
    match crate::recv::files::finalize_incoming(
        &host,
        log.as_ref(),
        inc,
        &dir,
        rename_to.as_deref(),
        daemon,
        &from,
        &report,
        &delivery,
    )
    .await
    {
        Ok(true) if verified => Completion::Verified { name },
        Ok(true) => Completion::Unverified,
        Ok(false) => Completion::NotPlaced,
        Err(e) => Completion::Failed(e),
    }
}

/// A write to an incoming file failed. Report it on this side (must-see), drop
/// the partial, and return the typed refusal (`id`, token, sentence) for the
/// sender. `need` is what was still to come and `free` what the disk has now,
/// so a full disk says by how much instead of calling the file corrupt.
fn refuse_failed_write(
    inc: IncomingFile,
    dir: &Path,
    wf: &crate::recv::WriteFailure,
    from: &str,
    daemon: bool,
    report: &RecvReport,
    log: &dyn LogSink,
    host: &dyn HostServices,
) -> (String, &'static str, String) {
    let need = inc
        .size
        .saturating_sub(inc.received.load(Ordering::Relaxed));
    let free = host.free_space(dir);
    let (token, msg) =
        crate::recv::files::storage_refusal(wf.kind, &inc.name, &wf.detail, Some(need), free);
    let from = if from.is_empty() { "the sender" } else { from };
    log.critical(&log.paint(
        Tone::Err,
        &format!("  refused {} from {from}: {msg}", inc.name),
    ));
    note_refusal(
        report,
        daemon,
        &inc.name,
        inc.size,
        token,
        &msg,
        crate::recv::report::storage_kind(token),
    );
    let id = inc.id.clone();
    let part = inc.part_path.clone();
    drop(inc);
    crate::recv::discard_partial(&part);
    (id, token, msg)
}

/// Record a refusal for a one-shot receive's outcome (`recv_report`). The
/// daemon serves many senders and ends with none of them, so it keeps no list.
fn note_refusal(
    report: &RecvReport,
    daemon: bool,
    name: &str,
    size: u64,
    token: &str,
    msg: &str,
    class: RefusalClass,
) {
    if !daemon {
        report.note_refused(name, size, token, msg, class);
    }
}
/// Publish `starting` before the packet endpoint is created, and return the
/// state dispatch keeps while `l3_start` runs. Split out so the ordering is
/// testable without a TUN: the callback runs exactly once, before the caller
/// performs its (possibly slow) start.
#[cfg(feature = "mesh")]
fn l3_start_begin(mode: L3Mode, report: &mut dyn FnMut(&str)) -> L3Status {
    let mode_word = match mode {
        L3Mode::Userspace => "userspace",
        L3Mode::Kernel | L3Mode::Auto => "kernel",
    };
    let status = L3Status::starting(mode_word);
    if let Ok(text) = serde_json::to_string(&status) {
        report(&text);
    }
    status
}

#[cfg(test)]
mod caps_reannounce_tests {
    use super::caps_reannounce;

    #[test]
    fn a_grant_or_last_revoke_is_announced_on_live_links() {
        assert_eq!(caps_reannounce(false, true).unwrap()["shell"], true);
        assert_eq!(caps_reannounce(true, false).unwrap()["shell"], false);
        assert_eq!(caps_reannounce(true, false).unwrap()["type"], "caps");
        assert!(caps_reannounce(true, true).is_none());
        assert!(caps_reannounce(false, false).is_none());
    }
}

#[cfg(test)]
mod pake_expired_tests {
    use super::recv_pake_expired_message;

    #[test]
    fn older_version_only_when_no_peer_ran_a_ceremony() {
        assert!(recv_pake_expired_message(false, 60).contains("older version"));
        let m = recv_pake_expired_message(true, 60);
        assert!(!m.contains("older version"), "{m}");
        assert!(m.contains("60s") && m.contains("FRESH code"), "{m}");
    }
}

#[cfg(test)]
mod offer_consent_tests {
    use super::offer_has_consent;

    /// Eval item 6: `receive <code>` asked `accept? [y/N]` at a terminal while
    /// its help says a code never asks. The code's own sender is accepted.
    #[test]
    fn a_code_is_consent_and_nothing_else_is() {
        assert!(offer_has_consent(false, false, false, false, false, true));
        // A room offer from an unproven stranger still asks.
        assert!(!offer_has_consent(false, false, false, false, false, false));
        // The daemon never treats a code as consent: it holds no code.
        assert!(!offer_has_consent(true, false, false, false, false, true));
        assert!(offer_has_consent(true, false, false, true, false, false));
    }

    #[test]
    fn the_receive_help_promises_what_the_code_path_does() {
        let help = include_str!("../../../../cli/src/cli_def.rs");
        assert!(help.contains("`receive <code>` never asks"));
    }
}

#[cfg(test)]
mod resume_own_stream_tests {
    use super::{resume_replaces_own_stream, stdout_streams_of_transfer, transfer_moved_link, Lingering};
    use filament_transport::net::SourceId;

    /// A warm send that fell back: the transfer was accepted on the daemon's
    /// link and is offered again, same id, from the same proven device over
    /// the sender's own link. That replaces the lingering stream whether or
    /// not the sender saw the accept. Anything short of that keeps the
    /// flowing check: another transfer id, a link that proved another device
    /// (or none), or the same link.
    #[test]
    fn a_transfer_moved_by_its_sender_to_another_link_replaces_its_stream() {
        let held = |pid, id, dev| [(pid, id, dev)].into_iter();
        assert!(transfer_moved_link(held("daemon", "t1", Some("boxa")), "cli", "t1", Some("boxa")));
        assert!(!transfer_moved_link(held("daemon", "t0", Some("boxa")), "cli", "t1", Some("boxa")));
        assert!(!transfer_moved_link(held("daemon", "t1", Some("boxc")), "cli", "t1", Some("boxa")));
        assert!(!transfer_moved_link(held("daemon", "t1", None), "cli", "t1", Some("boxa")));
        assert!(!transfer_moved_link(held("daemon", "t1", Some("boxa")), "cli", "t1", None));
        assert!(!transfer_moved_link(held("cli", "t1", Some("boxa")), "cli", "t1", Some("boxa")));
        // Every lingering stream must be that transfer's, and there must be one.
        assert!(!transfer_moved_link(
            [("daemon", "t1", Some("boxa")), ("x", "t1", Some("boxc"))].into_iter(),
            "cli",
            "t1",
            Some("boxa")
        ));
        assert!(!transfer_moved_link(std::iter::empty(), "cli", "t1", Some("boxa")));
    }

    /// The chaos replay's repaired send: it re-dialed the same sid and
    /// re-offered with resume, and the receiver ignored it as a duplicate.
    #[test]
    fn a_same_sender_resume_replaces_its_lingering_stream() {
        let old = Some(SourceId::next());
        let l = |pid: &'static str| Lingering { pid, id: "t1", accepted_on: old };
        assert!(resume_replaces_own_stream(true, [l("sid-a")].into_iter(), "sid-a", "t1", old));
        // Not a resume, on the link it was accepted on: a concurrent duplicate
        // keeps the flowing check.
        assert!(!resume_replaces_own_stream(false, [l("sid-a")].into_iter(), "sid-a", "t1", old));
        // A different sender (a rejoin on a new sid) keeps the flowing check.
        assert!(!resume_replaces_own_stream(true, [l("sid-a")].into_iter(), "sid-b", "t1", old));
        assert!(!resume_replaces_own_stream(true, [l("sid-a"), l("sid-b")].into_iter(), "sid-a", "t1", old));
    }

    /// The half-open link: our `file-accept` never reached the sender (our
    /// channel died first), so it re-dialed the same sid and offered the SAME
    /// transfer again, without resume because it never saw the accept. The
    /// stream we opened for that accept lingers and the fresh link reads busy;
    /// ignored as a duplicate, the send waited out its answer bound.
    #[test]
    fn a_same_transfer_reoffered_on_a_rebuilt_link_replaces_its_stream() {
        let (old, fresh) = (Some(SourceId::next()), Some(SourceId::next()));
        let l = |pid: &'static str, id: &'static str| Lingering { pid, id, accepted_on: old };
        assert!(resume_replaces_own_stream(false, [l("sid-a", "t1")].into_iter(), "sid-a", "t1", fresh));
        // The link the accept went out on is still there: it may yet arrive.
        assert!(!resume_replaces_own_stream(false, [l("sid-a", "t1")].into_iter(), "sid-a", "t1", old));
        // A different transfer of the same file name keeps the flowing check.
        assert!(!resume_replaces_own_stream(false, [l("sid-a", "t0")].into_iter(), "sid-a", "t1", fresh));
        // Another sender offering that id keeps it too.
        assert!(!resume_replaces_own_stream(false, [l("sid-a", "t1")].into_iter(), "sid-b", "t1", fresh));
        // A stream with no recorded link is never judged replaced.
        let unknown = Lingering { pid: "sid-a", id: "t1", accepted_on: None };
        assert!(!resume_replaces_own_stream(false, [unknown].into_iter(), "sid-a", "t1", fresh));
    }

    /// `-o -`: a re-offer of the same transfer finds its open stdout stream,
    /// from the same peer or the same verified sender re-dialed, so it never
    /// opens a second sink. Another transfer, or an unverified stranger
    /// reusing the id, is not that stream.
    #[test]
    fn stdout_reoffer_finds_its_open_stream() {
        let a = ("sid-a".to_string(), 1u32);
        let b = ("sid-b".to_string(), 2u32);
        let open = || {
            vec![(&a, "t1", Some("laptop")), (&b, "t2", None)].into_iter()
        };
        assert_eq!(stdout_streams_of_transfer(open(), "sid-a", "t1", Some("laptop")), vec![a.clone()]);
        assert_eq!(stdout_streams_of_transfer(open(), "sid-z", "t1", Some("laptop")), vec![a.clone()]);
        assert!(stdout_streams_of_transfer(open(), "sid-z", "t1", None).is_empty());
        assert!(stdout_streams_of_transfer(open(), "sid-z", "t1", Some("other")).is_empty());
        assert!(stdout_streams_of_transfer(open(), "sid-a", "t3", Some("laptop")).is_empty());
        assert_eq!(stdout_streams_of_transfer(open(), "sid-b", "t2", None), vec![b.clone()]);
    }
}

#[cfg(test)]
mod quiet_exit_tests {
    use super::quiet_exit_reason;

    #[test]
    fn a_code_receive_ends_after_its_files_even_while_the_browser_stays_connected() {
        // The B03 case: files done, idle, the browser's link still healthy.
        assert!(quiet_exit_reason(1, false, true, false, true).is_some());
        // Not before anything arrived, not mid-transfer, not with --keep-open.
        assert!(quiet_exit_reason(0, false, true, false, true).is_none());
        assert!(quiet_exit_reason(1, false, false, false, true).is_none());
        assert!(quiet_exit_reason(1, true, true, false, true).is_none());
        // A non-code receive keeps waiting while a healthy link is up (gate 6:
        // a bystander between two human-paced sends), and quiet-exits once clear.
        assert!(quiet_exit_reason(1, false, true, false, false).is_none());
        assert!(quiet_exit_reason(1, false, true, true, false).is_some());
    }
}

#[cfg(test)]
mod receive_timeout_tests {
    use super::receive_timed_out;
    use std::time::Duration;

    #[test]
    fn nothing_arrived_at_the_deadline_is_a_timeout() {
        assert!(receive_timed_out(
            Duration::from_secs(30),
            Some(Duration::from_secs(30)),
            0
        ));
        assert!(receive_timed_out(
            Duration::from_secs(31),
            Some(Duration::from_secs(30)),
            0
        ));
        assert!(!receive_timed_out(
            Duration::from_secs(29),
            Some(Duration::from_secs(30)),
            0
        ));
    }

    #[test]
    fn a_received_file_beats_the_deadline() {
        // The transfer happened; the clock must not turn a success into a
        // timeout because the sender stayed connected afterwards.
        assert!(!receive_timed_out(
            Duration::from_secs(99),
            Some(Duration::from_secs(30)),
            1
        ));
    }

    #[test]
    fn no_deadline_means_no_deadline() {
        assert!(!receive_timed_out(Duration::from_secs(86_400), None, 0));
        // 0 is the documented "wait without limit" value.
        assert!(!receive_timed_out(
            Duration::from_secs(86_400),
            Some(Duration::ZERO),
            0
        ));
    }
}

#[cfg(test)]
mod receive_expected_sha256_tests {
    use super::{sha256_matches, valid_sha256};

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn accepts_only_a_well_formed_sha256() {
        assert!(valid_sha256(HASH));
        assert!(valid_sha256(&HASH.to_uppercase()));
        assert!(!valid_sha256("abcd"));
        assert!(!valid_sha256(&format!("{HASH}00")));
        assert!(!valid_sha256(&"z".repeat(64)));
    }

    #[test]
    fn compares_digest_hex_case_insensitively_and_requires_a_digest() {
        assert!(sha256_matches(HASH, Some(HASH)));
        assert!(sha256_matches(HASH, Some(&HASH.to_uppercase())));
        assert!(!sha256_matches(HASH, None));
        assert!(!sha256_matches(HASH, Some(&"f".repeat(64))));
        assert!(!sha256_matches("invalid", Some(HASH)));
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use crate::driver::{Cancellation, DriverOutcome, Readiness};
    use crate::host::{NoHost, NoLog};
    use crate::recv::ports::RecvEnv;

    async fn invalid_receive_with(
        stop: &Cancellation,
        cleanup: &mut RecvCleanup,
    ) -> DriverOutcome<Result<()>> {
        // Validation precedes filesystem/network/UI setup, so this exercises
        // the actual return seam without a backend or process signal adapter.
        let (readiness, _watch) = Readiness::new();
        let mut env = RecvEnv::default();
        env.interactive_terminal = false;
        let ports = crate::recv::ports::test_support::ports(env);
        drive(
            "https://unused.invalid",
            None,
            PathBuf::new(),
            false,
            None,
            None,
            false,
            None,
            Some("invalid".into()),
            false,
            None,
            false,
            None,
            ShellPolicy::Granted,
            None,
            false,
            filament_transport::TransportContext::default(),
            Arc::new(NoLog),
            Arc::new(NoHost),
            ports,
            RecvReport::new(),
            stop,
            &readiness,
            cleanup,
        )
        .await
    }

    async fn invalid_receive(stop: &Cancellation) -> DriverOutcome<Result<()>> {
        let mut cleanup = RecvCleanup::default();
        invalid_receive_with(stop, &mut cleanup).await
    }

    #[tokio::test]
    async fn driver_setup_failure_returns_without_a_process_exit() {
        match invalid_receive(&Cancellation::default()).await {
            DriverOutcome::Returned(Err(error)) => {
                assert!(error.to_string().contains("--expect-sha256"));
            }
            other => panic!("expected validation failure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_library_engine_drives_the_real_receive_dispatch() {
        use crate::driver::Engine;
        let stop = Cancellation::default();
        let engine = Engine::start(stop.clone(), |stop, _readiness| async move {
            let mut cleanup = RecvCleanup::default();
            invalid_receive_with(&stop, &mut cleanup).await
        });
        match engine.wait().await.expect("engine task") {
            DriverOutcome::Returned(Err(error)) => {
                assert!(error.to_string().contains("--expect-sha256"));
            }
            other => panic!("expected validation failure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn driver_pre_cancel_is_local_and_returns_after_cleanup() {
        let first = Cancellation::default();
        first.cancel();
        assert!(matches!(
            invalid_receive(&first).await,
            DriverOutcome::Cancelled
        ));
        // Another invocation still runs validation, not cancellation.
        assert!(matches!(
            invalid_receive(&Cancellation::default()).await,
            DriverOutcome::Returned(Err(_))
        ));
    }

    fn empty_recv_state() -> RecvState {
        RecvState {
            by_sid: HashMap::new(),
            completing: HashMap::new(),
            verify_fails: HashMap::new(),
            completed: 0,
            ever_received: false,
            pending: Default::default(),
            pending_proven: Arc::new(Mutex::new(HashMap::new())),
            question_open: Arc::new(AtomicBool::new(false)),
            question_shown: Instant::now(),
            recv_pending_offers: HashMap::new(),
            recv_cers: HashMap::new(),
            recv_deadlines: HashMap::new(),
            parking: Vec::new(),
        }
    }

    /// Records the task destructor inside the cleanup order vector.
    struct PhaseDrop;
    impl Drop for PhaseDrop {
        fn drop(&mut self) {
            super::note_cleanup_phase("task_drop");
        }
    }

    #[tokio::test]
    async fn cleanup_stops_a_started_watchdog_before_tasks_and_flush() {
        super::CLEANUP_PHASES.with(|phases| phases.borrow_mut().clear());
        let mut cleanup = RecvCleanup {
            watchdog: crate::recv::lifecycle::LoopWatchdog::for_test(),
            ..RecvCleanup::default()
        };
        cleanup.watchdog.tick(Arc::new(NoLog));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        cleanup.tasks.push(tokio::spawn(async move {
            let _guard = PhaseDrop;
            let _ = entered_tx.send(());
            std::future::pending::<()>().await;
        }));
        entered_rx.await.unwrap();
        // `Some` makes finish enter the flush stage (an empty map parks nothing).
        cleanup.state = Some(empty_recv_state());
        cleanup.finish(&NoLog).await;
        assert_eq!(
            super::CLEANUP_PHASES.with(|phases| phases.borrow().clone()),
            vec![
                "watchdog",
                "writers",
                "sync_tasks",
                "task_drop",
                "tasks",
                "flush",
            ]
        );
    }

    #[tokio::test]
    async fn cancellation_then_cleanup_stops_a_started_watchdog() {
        super::CLEANUP_PHASES.with(|phases| phases.borrow_mut().clear());
        let mut cleanup = RecvCleanup {
            watchdog: crate::recv::lifecycle::LoopWatchdog::for_test(),
            ..RecvCleanup::default()
        };
        let log = Arc::new(NoLog);
        let weak = Arc::downgrade(&log);
        cleanup.watchdog.tick(log);
        let stop = Cancellation::default();
        stop.cancel();
        // The real driver seam: cancellation resolves, then its cleanup runs.
        assert!(matches!(
            invalid_receive_with(&stop, &mut cleanup).await,
            DriverOutcome::Cancelled
        ));
        assert!(
            weak.upgrade().is_none(),
            "cleanup joined the started watchdog and released its sink"
        );
        assert_eq!(
            super::CLEANUP_PHASES.with(|phases| phases.borrow().clone()),
            vec!["watchdog", "writers", "sync_tasks", "tasks"]
        );
    }

    /// A blocking writer is admitted work, not an abortable task: cleanup must
    /// wait for it before flushing, and must not report a finished epilogue
    /// while it still runs.
    #[tokio::test]
    async fn cleanup_awaits_a_gated_blocking_writer_before_flush() {
        let trace = Arc::new(Mutex::new(Vec::new()));
        let cleanup = RecvCleanup {
            state: Some(empty_recv_state()),
            trace: Some(Arc::clone(&trace)),
            ..RecvCleanup::default()
        };
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let writer_trace = Arc::clone(&trace);
        let writers = cleanup.writers.clone();
        cleanup.writers.spawn("peer-gated".into(), 1, move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
            writer_trace.lock().unwrap().push("writer");
        });
        let (finished_tx, mut finished_rx) = tokio::sync::oneshot::channel();
        let running = tokio::spawn(async move {
            let mut cleanup = cleanup;
            cleanup.finish(&NoLog).await;
            let _ = finished_tx.send(());
            cleanup
        });
        started_rx.await.unwrap();
        // join_all takes every handle before awaiting, so an empty group while
        // the writer is still gated proves cleanup reached the writer join.
        tokio::time::timeout(Duration::from_secs(1), async {
            while !writers.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cleanup reached the writer join");
        // The writer is provably still inside its blocking call, and cleanup
        // has recorded only the pre-writer stage, never the flush.
        let phases = trace.lock().unwrap().clone();
        assert_eq!(
            phases,
            vec!["watchdog"],
            "cleanup advanced past the writer join"
        );
        assert!(
            finished_rx.try_recv().is_err(),
            "finish returned while an admitted write was still running"
        );
        release_tx.send(()).unwrap();
        let cleanup = running.await.expect("cleanup task");
        finished_rx.await.expect("cleanup completion");
        let phases = trace.lock().unwrap().clone();
        assert_eq!(
            phases,
            vec![
                "watchdog",
                "writer",
                "writers",
                "sync_tasks",
                "tasks",
                "flush",
            ],
            "the admitted write completed before the flush stage"
        );
        assert!(cleanup.writers.is_empty(), "cleanup drained every writer");
    }

    #[tokio::test]
    async fn writer_reaping_joins_finished_tasks_and_keeps_running_ones() {
        let writers = WriterTasks::default();
        let (running_started_tx, running_started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (running_done_tx, running_done_rx) = tokio::sync::oneshot::channel();
        writers.spawn("peer-running".into(), 7, move || {
            let _ = running_started_tx.send(());
            let _ = release_rx.recv();
            let _ = running_done_tx.send(());
        });
        running_started_rx.await.unwrap();

        let (quick_done_tx, quick_done_rx) = tokio::sync::oneshot::channel();
        writers.spawn("peer-quick".into(), 8, move || {
            let _ = quick_done_tx.send(());
        });
        quick_done_rx.await.unwrap();
        // Reap by observing completion, not by sleeping: the running writer
        // must survive, the finished one must be joined and released.
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                writers.reap(&NoLog).await;
                let tasks = writers.tasks.lock().unwrap();
                if tasks.len() == 1 && tasks.values().all(|task| task.sid == 7) {
                    break;
                }
                drop(tasks);
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("finished writer handle is reaped");

        release_tx.send(()).unwrap();
        running_done_rx.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !writers.is_empty() {
                writers.reap(&NoLog).await;
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("completed running writer is reaped");
    }

    /// A verify re-request must join this stream's writers before re-arming
    /// its completion gate; otherwise a post-decrement writer could claim the
    /// next generation.
    #[tokio::test]
    async fn verify_retry_joins_stream_writers_before_reset() {
        let writers = WriterTasks::default();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        writers.spawn("peer".into(), 7, move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
        });
        started_rx.await.unwrap();

        let joiner = {
            let writers = writers.clone();
            tokio::spawn(async move {
                writers.join_sid("peer", 7, &NoLog).await;
                writers
            })
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            while !writers.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("join_sid took the stream's writer handle");
        assert!(
            !joiner.is_finished(),
            "join_sid must wait for the stream's writer"
        );
        release_tx.send(()).unwrap();
        let writers = joiner.await.expect("join task");
        assert!(
            writers.is_empty(),
            "the stream's writer is joined and drained"
        );
    }

    fn completion_writer(
        inflight: &Arc<AtomicI64>,
        end_seen: &Arc<AtomicBool>,
        completion: &Arc<crate::recv::CompletionGate>,
        tx: mpsc::UnboundedSender<Ev>,
    ) -> InflightGuard {
        InflightGuard {
            inflight: Arc::clone(inflight),
            end_seen: Arc::clone(end_seen),
            completion: Arc::clone(completion),
            tx,
            write_err: Arc::new(Mutex::new(None)),
            pid: "peer".into(),
            sid: 7,
        }
    }

    /// Write-before-end: the last writer drains completely before file-end
    /// arrives. File-end must take the inline fast path and publish end_seen.
    /// (The old read-then-store window itself is forced inside
    /// `CompletionGate::file_end` by the library regression test.)
    #[test]
    fn file_end_claims_after_the_last_writer_drained_first() {
        let inflight = Arc::new(AtomicI64::new(1));
        let end_seen = Arc::new(AtomicBool::new(false));
        let completion = Arc::new(crate::recv::CompletionGate::default());
        let (tx, mut rx) = mpsc::unbounded_channel();

        drop(completion_writer(&inflight, &end_seen, &completion, tx));
        assert!(rx.try_recv().is_err(), "writer saw no end yet");
        assert!(
            completion.file_end(&inflight, &end_seen),
            "file-end claims inline after the writer drained first"
        );
        assert!(end_seen.load(Ordering::SeqCst), "end_seen is published");
        assert!(
            rx.try_recv().is_err(),
            "an inline completion needs no MaybeComplete event"
        );
        assert!(
            !completion.last_writer(1, &end_seen),
            "the writer cannot claim a second completion"
        );
    }

    /// The ordinary deferred path: file-end arrives while a writer is still in
    /// flight, so the last writer emits the one MaybeComplete.
    #[test]
    fn file_end_defers_to_the_last_writer_and_it_emits_once() {
        let inflight = Arc::new(AtomicI64::new(1));
        let end_seen = Arc::new(AtomicBool::new(false));
        let completion = Arc::new(crate::recv::CompletionGate::default());
        let (tx, mut rx) = mpsc::unbounded_channel();
        assert!(!completion.file_end(&inflight, &end_seen));
        drop(completion_writer(&inflight, &end_seen, &completion, tx));
        match rx.try_recv() {
            Ok(Ev::MaybeComplete(pid, sid)) => {
                assert_eq!((pid.as_str(), sid), ("peer", 7));
            }
            Ok(other) => panic!("unexpected event: {other:?}"),
            Err(error) => panic!("the last writer must emit MaybeComplete: {error}"),
        }
        assert!(rx.try_recv().is_err(), "exactly one MaybeComplete");
    }

    /// A verify re-request re-inserts the stream: the gate must be re-armed so
    /// the next last writer can complete it again exactly once.
    #[test]
    fn completion_gate_rearms_after_a_verify_retry() {
        let inflight = Arc::new(AtomicI64::new(0));
        let end_seen = Arc::new(AtomicBool::new(false));
        let completion = Arc::new(crate::recv::CompletionGate::default());
        let (tx, mut rx) = mpsc::unbounded_channel();
        assert!(completion.file_end(&inflight, &end_seen));
        completion.reset(&end_seen);
        assert!(!end_seen.load(Ordering::SeqCst));

        inflight.store(1, Ordering::SeqCst);
        assert!(!completion.file_end(&inflight, &end_seen));
        drop(completion_writer(&inflight, &end_seen, &completion, tx));
        match rx.try_recv() {
            Ok(Ev::MaybeComplete(pid, sid)) => {
                assert_eq!((pid.as_str(), sid), ("peer", 7));
            }
            Ok(other) => panic!("unexpected event: {other:?}"),
            Err(error) => panic!("the re-armed last writer must emit MaybeComplete: {error}"),
        }
        assert!(
            rx.try_recv().is_err(),
            "exactly one MaybeComplete after reset"
        );
    }

    /// Both sides observe the completed state (file-end stored end_seen, then
    /// the last writer drained and read it, then file-end read zero inflight).
    /// Only the claim CAS may emit MaybeComplete.
    #[test]
    fn file_end_and_last_writer_emit_one_maybe_complete_when_both_see_zero() {
        let inflight = Arc::new(AtomicI64::new(1));
        let end_seen = Arc::new(AtomicBool::new(false));
        let completion = Arc::new(crate::recv::CompletionGate::default());
        let (tx, mut rx) = mpsc::unbounded_channel();

        // File-end's store half lands, but its inflight load has not run yet.
        end_seen.store(true, Ordering::SeqCst);
        // The last writer drains and sees end_seen: it claims the one event.
        drop(completion_writer(&inflight, &end_seen, &completion, tx));
        match rx.try_recv() {
            Ok(Ev::MaybeComplete(pid, sid)) => {
                assert_eq!((pid.as_str(), sid), ("peer", 7));
            }
            Ok(other) => panic!("unexpected event: {other:?}"),
            Err(error) => panic!("the last writer must emit MaybeComplete: {error}"),
        }
        assert!(rx.try_recv().is_err(), "exactly one MaybeComplete");
        // File-end's load half now observes zero too; the claim CAS must make
        // it defer instead of processing a second completion.
        assert!(!completion.file_end(&inflight, &end_seen));
        assert!(rx.try_recv().is_err(), "the late file-end cannot duplicate");
    }

    #[derive(Default)]
    struct SyncTestTransport;

    #[async_trait::async_trait]
    impl filament_transport::net::Transport for SyncTestTransport {
        async fn send_control(&self, _msg: &Value) -> anyhow::Result<()> {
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
    }

    #[cfg(feature = "mount-server")]
    fn sync_server(
        stream: tokio::sync::mpsc::Receiver<Option<bytes::Bytes>>,
    ) -> crate::sync::serving::SyncServeTask {
        let transport: Arc<dyn filament_transport::net::Transport> = Arc::new(SyncTestTransport);
        let mux = crate::l2::Mux::new(transport.clone(), Arc::new(NoHost));
        crate::sync::serving::spawn_sync_server(crate::sync::serving::SyncServeConfig {
            transport,
            mux,
            sid: 0x8000_0101,
            root: std::env::temp_dir(),
            pin: crate::sync::RootPin::path_only(&std::env::temp_dir()),
            delete: false,
            dry_run: false,
            stream,
            max_record_bytes: crate::sync::MAX_SYNC_RECORD_BYTES,
            finalization_gate: None,
            staging_gate: None,
        })
    }

    #[tokio::test]
    async fn finished_per_open_tasks_are_reaped_while_live_ones_stay_owned() {
        let mut tasks = crate::recv::lifecycle::Tasks::default();
        for _ in 0..32 {
            tasks.push(tokio::spawn(async {}));
        }
        let (live_tx, live_rx) = tokio::sync::oneshot::channel::<()>();
        tasks.push(tokio::spawn(async move {
            let _ = live_rx.await;
        }));
        let _keep_live = live_tx;
        tokio::time::timeout(Duration::from_secs(1), async {
            while tasks.len() > 1 {
                tasks.reap(&NoLog).await;
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("finished tasks are reaped");
        assert_eq!(tasks.len(), 1);
        tasks.stop().await;
        assert_eq!(tasks.len(), 0);
    }

    struct FakeStdin {
        stopped: Arc<AtomicBool>,
        joined: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl crate::recv::ports::StdinOwner for FakeStdin {
        fn stop(&mut self) {
            self.stopped.store(true, Ordering::SeqCst);
        }
        fn join(&mut self) -> crate::recv::ports::StdinOutcome {
            self.joined.store(true, Ordering::SeqCst);
            match self.handle.take().map(|h| h.join()) {
                Some(Ok(())) => crate::recv::ports::StdinOutcome::Joined,
                Some(Err(_)) => crate::recv::ports::StdinOutcome::Detached("fake panic"),
                None => crate::recv::ports::StdinOutcome::NotStarted,
            }
        }
    }

    #[tokio::test]
    async fn cleanup_stops_and_joins_an_active_stdin_sender() {
        let stopped = Arc::new(AtomicBool::new(false));
        let joined = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let stop_thread = stopped.clone();
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                if tx.send(Ev::StdinLine("tick".into())).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        // The sender is provably active before cleanup starts.
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("active sender")
            .expect("an event");
        let mut cleanup = RecvCleanup {
            stdin: Some(Box::new(FakeStdin {
                stopped: stopped.clone(),
                joined: joined.clone(),
                handle: Some(handle),
            })),
            ..RecvCleanup::default()
        };
        cleanup.finish(&NoLog).await;
        assert!(stopped.load(Ordering::SeqCst), "stop before join");
        assert!(joined.load(Ordering::SeqCst), "join completed");
        assert_eq!(
            cleanup.stdin_outcome,
            crate::recv::ports::StdinOutcome::Joined
        );
        while rx.try_recv().is_ok() {}
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(rx.try_recv().is_err(), "no StdinLine after stop+join");
    }

    #[cfg(feature = "mount-server")]
    #[tokio::test]
    async fn sync_task_reaping_and_cleanup_join_owned_servers() {
        let (finished_tx, finished_rx) = tokio::sync::mpsc::channel(1);
        drop(finished_tx);
        let mut cleanup = RecvCleanup::default();
        let sync_tasks = cleanup.sync_tasks.clone();
        sync_tasks
            .track_sync_task(
                "peer-finished".into(),
                0x8000_0101,
                SyncTask(sync_server(finished_rx)),
                &NoLog,
            )
            .await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while !sync_tasks
                .0
                .lock()
                .unwrap()
                .values()
                .next()
                .unwrap()
                .is_finished()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("closed sync stream completes its server");
        sync_tasks.reap_sync_tasks(&NoLog).await;
        assert!(
            sync_tasks.0.lock().unwrap().is_empty(),
            "completed owner is joined and removed"
        );

        let (_cancel_tx, cancel_rx) = tokio::sync::mpsc::channel(1);
        sync_tasks
            .track_sync_task(
                "peer-revoked".into(),
                0x8000_0102,
                SyncTask(sync_server(cancel_rx)),
                &NoLog,
            )
            .await;
        let (_survivor_tx, survivor_rx) = tokio::sync::mpsc::channel(1);
        sync_tasks
            .track_sync_task(
                "peer-live".into(),
                0x8000_0103,
                SyncTask(sync_server(survivor_rx)),
                &NoLog,
            )
            .await;
        sync_tasks.cancel_sync_for_pid("peer-revoked", &NoLog).await;
        assert!(
            sync_tasks
                .0
                .lock()
                .unwrap()
                .contains_key(&("peer-live".into(), 0x8000_0103)),
            "peer teardown must not cancel another peer's stream"
        );
        sync_tasks.stop_sync_tasks(&NoLog).await;
        assert!(
            sync_tasks.0.lock().unwrap().is_empty(),
            "shutdown cancels, joins, and drains owners"
        );
    }

    /// A revocation that dooms several peers cancels all their served syncs
    /// first and joins them under ONE shared deadline, so the loop is held
    /// for at most one SYNC_JOIN_BOUND for the whole set (not one per peer),
    /// and a peer outside the set keeps its stream.
    #[cfg(feature = "mount-server")]
    #[tokio::test]
    async fn a_doomed_set_cancels_its_syncs_under_one_shared_deadline() {
        let cleanup = RecvCleanup::default();
        let sync_tasks = cleanup.sync_tasks.clone();
        let mut keep = Vec::new();
        for (i, pid) in ["doomed-a", "doomed-b", "doomed-c", "survivor"].iter().enumerate() {
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            keep.push(tx);
            sync_tasks
                .track_sync_task(
                    (*pid).into(),
                    0x8000_0200 + i as u32,
                    SyncTask(sync_server(rx)),
                    &NoLog,
                )
                .await;
        }
        let start = filament_transport::clock::Instant::now();
        sync_tasks
            .cancel_sync_for_pids(&["doomed-a", "doomed-b", "doomed-c"], &NoLog)
            .await;
        assert!(
            start.elapsed() < crate::sync::SYNC_JOIN_BOUND,
            "the set was joined one bound per peer ({:?})",
            start.elapsed()
        );
        let left: Vec<String> =
            sync_tasks.0.lock().unwrap().keys().map(|(p, _)| p.clone()).collect();
        assert_eq!(left, vec!["survivor".to_string()], "the doomed set was not fully cancelled");
        sync_tasks.stop_sync_tasks(&NoLog).await;
        drop(keep);
    }
}

#[cfg(test)]
mod peer_step_tests {
    use super::*;
    use crate::host::NoLog;

    /// The daemon survives a peer's failure: the step is skipped, not the loop.
    #[test]
    fn daemon_skips_a_failed_peer_step() {
        let r: Result<bool> = Err(anyhow::anyhow!("ICE config: no answer within 3s"));
        assert!(matches!(
            peer_step(true, "p1", "adoption", r, &NoLog),
            Ok(None)
        ));
    }

    /// A one-shot receive still fails, with the very error it met (no added
    /// context: the exit-code taxonomy classifies on that text).
    #[test]
    fn one_shot_keeps_the_error_unchanged() {
        let r: Result<bool> = Err(anyhow::anyhow!("ICE config: no answer within 3s"))
            .context("direct fallback adoption failed for peer p1 on receive path");
        let e = peer_step(false, "p1", "adoption", r, &NoLog).unwrap_err();
        assert_eq!(
            format!("{e:#}"),
            "direct fallback adoption failed for peer p1 on receive path: ICE config: no answer within 3s"
        );
    }

    /// The daemon's skip line goes to the injected sink, not to a terminal.
    #[test]
    fn a_skipped_step_is_logged_to_the_sink() {
        let log = crate::host::VecLog::new();
        let r: Result<bool> = Err(anyhow::anyhow!("ICE config: no answer within 3s"));
        assert!(matches!(
            peer_step(true, "p1", "adoption", r, &log),
            Ok(None)
        ));
        let lines = log.take();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].0, crate::host::Level::Debug);
        assert!(
            lines[0]
                .1
                .contains("PEER-STEP-FAILED peer=p1 step=adoption"),
            "{:?}",
            lines[0].1
        );
    }

    /// Success passes the value through in both modes.
    #[test]
    fn success_passes_through() {
        assert!(matches!(
            peer_step(true, "p1", "adoption", Ok(true), &NoLog),
            Ok(Some(true))
        ));
        assert!(matches!(
            peer_step(false, "p1", "adoption", Ok(false), &NoLog),
            Ok(Some(false))
        ));
    }
}

#[cfg(test)]
mod front_question_tests {
    use super::*;
    use crate::host::{Level, VecLog};
    use crate::present::NoScreen;

    /// A presentation with no screen must not let a pending question vanish.
    /// Unless the caller already printed its permanent copy, the question goes
    /// to the sink; the ask path itself is untouched, so it still waits.
    #[test]
    fn an_unfronted_question_reaches_the_sink_once() {
        let log = VecLog::new();
        front_question(&NoScreen, &log, "keep x? [y/n]", false);
        assert_eq!(
            log.take(),
            vec![(Level::Critical, "keep x? [y/n]".to_string())]
        );

        front_question(&NoScreen, &log, "keep x? [y/n]", true);
        assert!(
            log.take().is_empty(),
            "the caller's permanent line already carried the question"
        );
    }
}

#[cfg(test)]
mod settle_tests {
    use super::*;

    #[test]
    fn park_budget_bounds() {
        // Empty: park.
        assert!(park_budget_ok(0, 0));
        // Room: park.
        assert!(park_budget_ok(1, 31));
        // Per-link cap (2): third concurrent open on the same link denies.
        assert!(!park_budget_ok(2, 2));
        // Per-daemon cap (32): the 33rd concurrent open denies.
        assert!(!park_budget_ok(0, 32));
        assert!(!park_budget_ok(1, 32));
    }

    /// Every sweep arm: the release condition, and each way a hold goes
    /// stale. Pure, so these are exhaustive and clock-free. The record is
    /// what stops a later edit from widening "fire" (e.g. dropping the
    /// generation check) without noticing.
    #[test]
    fn sweep_arms_cover_fire_and_each_stale_way() {
        use cap::BindingStrength as B;
        let now = Instant::now();
        let past = now + Duration::from_secs(3);
        let deadline = now + Duration::from_secs(2);
        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];
        // Same link generation, same key, Proven -> release.
        assert!(matches!(
            sweep_arm(key_a, 7, Some((B::Proven, Some(key_a), 7)), now, deadline),
            SweepArm::Fire
        ));
        // Not proven yet, deadline ahead -> keep waiting.
        assert!(matches!(
            sweep_arm(key_a, 7, Some((B::Inferred, Some(key_a), 7)), now, deadline),
            SweepArm::Keep
        ));
        assert!(matches!(
            sweep_arm(key_a, 7, Some((B::None, None, 7)), now, deadline),
            SweepArm::Keep
        ));
        // Deadline passed -> expire (denied at the bound).
        assert!(matches!(
            sweep_arm(
                key_a,
                7,
                Some((B::Inferred, Some(key_a), 7)),
                past,
                deadline
            ),
            SweepArm::Expired
        ));
        // A different key on the link -> the peer re-keyed.
        assert!(matches!(
            sweep_arm(key_a, 7, Some((B::Proven, Some(key_b), 7)), now, deadline),
            SweepArm::IdentityChanged
        ));
        // Same key, NEWER generation -> replaced. This is the case a
        // pid+key-only hold got wrong: it would have fired into a transport
        // that never carried the challenge, or closed a stranger's sid.
        assert!(matches!(
            sweep_arm(key_a, 7, Some((B::Proven, Some(key_a), 8)), now, deadline),
            SweepArm::Replaced
        ));
        // No link -> dropped.
        assert!(matches!(
            sweep_arm(key_a, 7, None, now, deadline),
            SweepArm::Dropped
        ));
    }

    /// A hold must expire on its own deadline: the settle re-drive installs
    /// one and spawns a removal timer, and the pure rule behind both is this.
    #[test]
    fn challenge_hold_expires_at_its_deadline() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(20);
        assert!(!hold_expired(deadline, now));
        assert!(!hold_expired(deadline, now + Duration::from_secs(19)));
        assert!(hold_expired(deadline, deadline));
        assert!(hold_expired(deadline, deadline + Duration::from_secs(1)));
    }

    #[test]
    fn settle_timeout_reason_names_the_bound() {
        let r = settle_timeout_reason(2000);
        assert!(r.contains("2000"), "reason must name the bound: {r}");
        assert!(r.contains("retry"), "reason must offer the retry: {r}");
    }
}

#[cfg(test)]
mod expiry_redrive_tests {
    use super::{deny_is_proof_attributable, policy_decline_msg};
    use filament_cap::capability as cap;

    /// The lab defect: an exec denied because the guest's invitation had ended
    /// was parked "for identity proof", then RE-DRIVEN and run once the peer
    /// proved its key. A proof can only supply proof; a decision it cannot
    /// change must keep its verdict.
    #[test]
    fn the_redrive_never_overturns_a_final_deny() {
        for reason in [
            crate::refusal::expired_reason(1_760_000_000),
            crate::refusal::CEILING_REASON.to_string(),
            cap::REVOKED_REASON.to_string(),
            "device revoked".to_string(),
            "shell revoked for 'b' here".to_string(),
            "explicitly denied by owner (deniedCaps)".to_string(),
            crate::refusal::UNRECOGNIZED_REASON.to_string(),
        ] {
            assert!(
                !deny_is_proof_attributable(&reason),
                "parked a final deny: {reason}"
            );
        }
    }

    /// The settle path still exists for what it was built for: a deny that is
    /// about the binding not being proven yet.
    #[test]
    fn a_deny_about_missing_proof_still_parks() {
        for reason in [
            "identity not proven",
            "fleet device: action needs an explicit grant (deliberate tier or out of scope)",
            "device not granted shell",
            "no shell cap / untrusted",
        ] {
            assert!(
                deny_is_proof_attributable(reason),
                "refused to park: {reason}"
            );
        }
    }

    /// A send refused for a known cause carries it, so the sender can say
    /// "access expired at ..." instead of a bare "declined".
    #[test]
    fn a_policy_decline_carries_its_reason() {
        let r = crate::refusal::expired_reason(1_760_000_000);
        let m = policy_decline_msg("x", Some(&r));
        assert_eq!(m["type"], "file-decline");
        assert_eq!(m["reason"], "expired");
        assert!(m["error"]
            .as_str()
            .unwrap()
            .starts_with("access expired at"));
        let rv = policy_decline_msg("x", Some("device revoked"));
        assert_eq!(rv["reason"], "cert-revoked");
        // A person's plain no (or an unknown reason) stays a plain decline.
        assert!(policy_decline_msg("x", None).get("reason").is_none());
        assert!(policy_decline_msg("x", Some("unverified peer"))
            .get("reason")
            .is_none());
    }
}

/// The linked-fleet re-dial offer decision (`linked_fleet_offer_action`).
/// Live shape: charlie held an installed WebRTC link to bravo, bravo
/// re-offered on the fleet channel once a second, and every offer was
/// buffered with "no pending yet", so the direct path never armed.
#[cfg(test)]
mod linked_fleet_offer_tests {
    use super::{
        fleet_arm_allowed, fleet_arm_skips_pair_link, fleet_standing_after_rotation,
        linked_fleet_offer_action as decide, refuse_forgotten_dial, LinkedFleetOffer,
    };
    use filament_transport::clock::Instant;
use std::time::Duration;

    const FLEET: &str = "chan-fleet";
    const LOW: &str = "sid-aaa";
    const HIGH: &str = "sid-zzz";

    /// A fleet-channel offer from a linked, fleet-shaped sibling with no
    /// pending arms exactly one pending, and which role it takes follows the
    /// same sid comparison as the fleet adoption arm: the lower sid is the
    /// dialer, the higher sid only answers the offer it was sent.
    #[test]
    fn a_fleet_offer_on_a_shaped_link_with_no_pending_arms_one() {
        // We are the higher sid: the peer is the elected dialer, we answer.
        assert_eq!(
            decide(true, false, Some(FLEET), Some(FLEET), true, false, HIGH, LOW),
            LinkedFleetOffer::ArmAnswer
        );
        // We are the lower sid: we are the elected dialer.
        assert_eq!(
            decide(true, false, Some(FLEET), Some(FLEET), true, false, LOW, HIGH),
            LinkedFleetOffer::ArmDial
        );
    }

    /// Once that pending exists, the identical offer (the sibling re-emits
    /// every 1.2 s) is fed into it and never arms a second one, from either
    /// role and whatever else is true of the link.
    #[test]
    fn a_repeat_offer_feeds_the_existing_pending() {
        for (me, peer) in [(HIGH, LOW), (LOW, HIGH)] {
            for has_link in [false, true] {
                for shaped in [false, true] {
                    for ch in [None, Some(FLEET), Some("chan-pair")] {
                        assert_eq!(
                            decide(has_link, true, ch, Some(FLEET), shaped, false, me, peer),
                            LinkedFleetOffer::Feed,
                            "a pending peer was re-armed (link={has_link} shaped={shaped} ch={ch:?})"
                        );
                    }
                }
            }
        }
    }

    /// Everything that is not the linked-fleet case keeps buffering: a
    /// `ch`-less unicast offer, an offer on another channel, an empty `ch`,
    /// no fleet channel of our own, no link, or a link that is not
    /// fleet-shaped (a paired or trusted link).
    #[test]
    fn every_other_offer_still_buffers() {
        for (me, peer) in [(HIGH, LOW), (LOW, HIGH)] {
            // ch-less unicast offer on a shaped link.
            assert_eq!(
                decide(true, false, None, Some(FLEET), true, false, me, peer),
                LinkedFleetOffer::Buffer
            );
            // Another meeting place (a pair channel) on a shaped link.
            assert_eq!(
                decide(true, false, Some("chan-pair"), Some(FLEET), true, false, me, peer),
                LinkedFleetOffer::Buffer
            );
            // An empty `ch` never matches, even against an empty fleet channel.
            assert_eq!(
                decide(true, false, Some(""), Some(""), true, false, me, peer),
                LinkedFleetOffer::Buffer
            );
            // We are in no fleet.
            assert_eq!(
                decide(true, false, Some(FLEET), None, true, false, me, peer),
                LinkedFleetOffer::Buffer
            );
            // No link to the peer: not this case (the one-shot and
            // known-device arms own it).
            assert_eq!(
                decide(false, false, Some(FLEET), Some(FLEET), true, false, me, peer),
                LinkedFleetOffer::Buffer
            );
            assert_eq!(
                decide(false, false, Some(FLEET), Some(FLEET), false, false, me, peer),
                LinkedFleetOffer::Buffer
            );
            // A link that is not fleet-shaped.
            assert_eq!(
                decide(true, false, Some(FLEET), Some(FLEET), false, false, me, peer),
                LinkedFleetOffer::Buffer
            );
        }
    }

    /// A peer we saw on the FLEET CHANNEL is fleet-shaped for this decision
    /// even when its link still carries a pair expectation. The two ends can
    /// file the same peer under different relationships (the peer still holds
    /// us as a paired device while we forgot it): the pair expectation kept
    /// the link out of the fleet shape, so the fleet direct was never armed on
    /// either end, the peer sat with no transport at all, and nothing was ever
    /// refused or admitted. The fleet relationship is the certificate-proven
    /// one and it wins here.
    #[test]
    fn a_fleet_pending_peer_arms_the_fleet_direct_despite_a_pair_expectation() {
        for (me, peer) in [(HIGH, LOW), (LOW, HIGH)] {
            let want = if me < peer {
                LinkedFleetOffer::ArmDial
            } else {
                LinkedFleetOffer::ArmAnswer
            };
            assert_eq!(
                decide(true, false, Some(FLEET), Some(FLEET), false, true, me, peer),
                want,
                "a fleet-pending peer on a pair-shaped link was not armed (me={me})"
            );
        }
    }

    /// The fleet-pending escape does not reach past the other rules: a pending
    /// is still fed, and an offer that does not name our fleet channel is
    /// still buffered.
    #[test]
    fn the_fleet_pending_escape_respects_the_other_rules() {
        // A pending peer is fed, never re-armed.
        assert_eq!(
            decide(true, true, Some(FLEET), Some(FLEET), false, true, HIGH, LOW),
            LinkedFleetOffer::Feed
        );
        // Another meeting place (a pair channel) is still not the fleet one.
        assert_eq!(
            decide(true, false, Some("chan-pair"), Some(FLEET), false, true, HIGH, LOW),
            LinkedFleetOffer::Buffer
        );
        // A ch-less unicast offer is still not the fleet one.
        assert_eq!(
            decide(true, false, None, Some(FLEET), false, true, HIGH, LOW),
            LinkedFleetOffer::Buffer
        );
        // No link to the peer at all: not this case.
        assert_eq!(
            decide(false, false, Some(FLEET), Some(FLEET), false, true, HIGH, LOW),
            LinkedFleetOffer::Buffer
        );
        // We are in no fleet, so there is no fleet channel to match.
        assert_eq!(
            decide(true, false, Some(FLEET), None, false, true, HIGH, LOW),
            LinkedFleetOffer::Buffer
        );
    }

    /// The whole input space, so no combination slips between the rules:
    /// arm iff link && !pending && ch == fleet channel (non-empty) && (shaped
    /// || the peer is fleet-pending), feed iff pending, buffer otherwise; the
    /// arm's role is the sid order.
    #[test]
    fn the_decision_is_exhaustive() {
        let chans = [None, Some(""), Some(FLEET), Some("chan-pair")];
        let fleets = [None, Some(FLEET)];
        for (me, peer) in [(HIGH, LOW), (LOW, HIGH)] {
            for has_link in [false, true] {
                for has_pending in [false, true] {
                    for shaped in [false, true] {
                        for pending_fleet in [false, true] {
                            for ch in chans {
                                for fleet in fleets {
                                    let got = decide(
                                        has_link,
                                        has_pending,
                                        ch,
                                        fleet,
                                        shaped,
                                        pending_fleet,
                                        me,
                                        peer,
                                    );
                                    let on_fleet =
                                        ch.is_some_and(|c| !c.is_empty()) && ch == fleet;
                                    let want = if has_pending {
                                        LinkedFleetOffer::Feed
                                    } else if has_link
                                        && (shaped || pending_fleet)
                                        && on_fleet
                                    {
                                        if me < peer {
                                            LinkedFleetOffer::ArmDial
                                        } else {
                                            LinkedFleetOffer::ArmAnswer
                                        }
                                    } else {
                                        LinkedFleetOffer::Buffer
                                    };
                                    assert_eq!(
                                        got, want,
                                        "link={has_link} pending={has_pending} shaped={shaped} fleet_pending={pending_fleet} ch={ch:?} fleet={fleet:?} me={me}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// The honest "not recognized" answer is owed to a forgotten peer EVEN
    /// WHILE we still hold a stale link to it. The link used to suppress the
    /// answer, so the forgotten device appeared, never connected, and said
    /// nothing about the owner: it waited out its whole window for a reply
    /// that was already true.
    #[test]
    fn a_forgotten_peer_is_refused_despite_a_stale_link() {
        assert!(
            refuse_forgotten_dial(false, true, true),
            "a stale link suppressed the honest refusal"
        );
    }
    /// The refusal still does not fire for a peer that is not forgotten, and
    /// a live direct pending (we are dialing that peer right now, on the same
    /// credential) keeps the offer in our own race.
    #[test]
    fn the_refusal_fires_only_for_a_forgotten_channel() {
        // Not forgotten: nothing to refuse.
        assert!(!refuse_forgotten_dial(false, false, false));
        assert!(!refuse_forgotten_dial(false, true, false));
        // We are dialing this peer right now: its offer is part of our race.
        assert!(!refuse_forgotten_dial(true, false, true));
        assert!(!refuse_forgotten_dial(true, true, true));
        // Forgotten, no pending, no link: the plain case still refuses.
        assert!(refuse_forgotten_dial(false, false, true));
    }

    /// The fleet arm is bounded: one per peer per window. The arm sites are
    /// event-driven (a roster push on every sync tick, a sibling re-offer
    /// every ~1.2 s) and each arm starts a direct attempt, so an unbounded arm
    /// fills the bounded retirement drain and then EVERY direct attempt fails
    /// closed for the whole session.
    #[test]
    fn the_fleet_arm_is_bounded_per_peer() {
        let start = Instant::now();
        let cooldown = Duration::from_secs(5);
        // A peer we never armed: allowed.
        assert!(fleet_arm_allowed(None, start, cooldown));
        // Armed just now: refused.
        assert!(!fleet_arm_allowed(Some(start), start, cooldown));
        // Still inside the window: refused.
        assert!(!fleet_arm_allowed(
            Some(start),
            start + Duration::from_secs(4),
            cooldown
        ));
        // The window has passed: allowed again.
        assert!(fleet_arm_allowed(
            Some(start),
            start + Duration::from_secs(5),
            cooldown
        ));
    }

    /// A fleet arm must not take over a live PAIR link, and must still arm
    /// for a forgotten one (the secret we no longer hold).
    #[test]
    fn a_fleet_arm_skips_a_live_pair_link_and_keeps_the_forgotten_one() {
        // A pair secret we still hold: a live pair relationship, skipped.
        assert!(fleet_arm_skips_pair_link(true, Some("pair-secret"), true));
        assert!(fleet_arm_skips_pair_link(false, Some("pair-secret"), true));
        // The same secret, but we no longer hold it: the peer was forgotten or
        // revoked here, so the fleet relationship may take the link over.
        assert!(!fleet_arm_skips_pair_link(true, Some("pair-secret"), false));
        assert!(!fleet_arm_skips_pair_link(false, Some("pair-secret"), false));
        // The fleet rendezvous secret is never a store entry: a fleet link
        // keeps arming.
        assert!(!fleet_arm_skips_pair_link(false, Some("fleet-rv"), false));
        // A trusted link with no secret at all has unknown standing (a code
        // ceremony, an ephemeral link): left alone.
        assert!(fleet_arm_skips_pair_link(true, None, false));
        // An untrusted link with no secret is the secretless fleet shape.
        assert!(!fleet_arm_skips_pair_link(false, None, false));
    }

    fn epoch(generation: u32) -> super::fleet_bind::Epoch {
        super::fleet_bind::Epoch {
            generation,
            source: filament_transport::net::SourceId::next(),
        }
    }

    /// A binding epoch rotation drops a fleet verdict earned on an OLDER
    /// binding, so the hello runs again on the new one. Without this, a
    /// sibling verified on the old binding stays a non-sibling forever.
    #[test]
    fn a_rotated_binding_re_earns_the_fleet_standing() {
        let (old, new) = (epoch(7), epoch(8));
        let mut standing = super::fleet_bind::Standing::default();
        let mut verified = std::collections::HashSet::new();
        let mut pending = std::collections::HashSet::new();
        verified.insert("sib".to_string());
        standing.verified("sib", old);
        standing.greeted("sib", old);
        assert!(
            fleet_standing_after_rotation(&mut standing, &mut verified, &mut pending, "sib", new),
            "the rotation did not drop the standing"
        );
        assert!(!verified.contains("sib"), "the stale standing survived");
        assert!(standing.hello_owed("sib", Some(new)), "the stale greeting still counts");
        assert!(pending.contains("sib"), "the hello was not queued again");
        // A peer that was not verified keeps its pending state, and the
        // rotation reports that nothing was standing.
        let mut pending2 = std::collections::HashSet::new();
        pending2.insert("other".to_string());
        assert!(!fleet_standing_after_rotation(
            &mut standing,
            &mut verified,
            &mut pending2,
            "other",
            new
        ));
        assert!(pending2.contains("other"), "the pending state was changed");
    }

    /// The ordering race: the peer rotates first and greets us on the NEW
    /// binding, and we verify that hello before our own rotation is
    /// processed. The rotation must keep that verdict (the peer has already
    /// greeted us on this binding and will not again), and it must still
    /// leave our hello OWED on the new binding (ours was sent on the old one),
    /// so the peer gets it and verifies us too. Either half missing is a link
    /// that stays unverified on one side for good.
    #[test]
    fn a_peer_that_rotates_and_greets_first_keeps_its_verdict_and_gets_our_hello() {
        let (old, new) = (epoch(7), epoch(8));
        let mut standing = super::fleet_bind::Standing::default();
        let mut verified = std::collections::HashSet::new();
        let mut pending = std::collections::HashSet::new();
        // Steady state on the old binding: mutual hellos done.
        verified.insert("sib".to_string());
        standing.verified("sib", old);
        standing.greeted("sib", old);
        // The new link is installed and the peer's hello for it verifies
        // BEFORE our rotation runs. "Already greeted" on the old binding does
        // not count here, so the answer-once arm answers it.
        assert!(standing.hello_owed("sib", Some(new)), "a hello from the old binding counted");
        assert!(standing.verified("sib", new), "a verdict on a new binding read as a repeat");
        // Then our rotation is processed.
        assert!(
            !fleet_standing_after_rotation(&mut standing, &mut verified, &mut pending, "sib", new),
            "a verdict earned on the installed binding was dropped as stale"
        );
        assert!(verified.contains("sib"), "the current verdict was removed");
        assert!(!pending.contains("sib"), "a hello was queued for a verified peer");
        assert!(
            standing.hello_owed("sib", Some(new)),
            "our hello is not owed on the new binding, so the peer never verifies us"
        );
        // Once we greet on the new binding, it is no longer owed: the mutual
        // hello still terminates.
        standing.greeted("sib", new);
        assert!(!standing.hello_owed("sib", Some(new)));
        assert!(
            !fleet_standing_after_rotation(&mut standing, &mut verified, &mut pending, "sib", new),
            "a repeat rotation event to the same binding changed the standing"
        );
        assert!(!standing.hello_owed("sib", Some(new)));
    }

    /// No installed link: nothing is owed and nothing is greeted.
    #[test]
    fn no_installed_link_owes_no_hello() {
        let standing = super::fleet_bind::Standing::default();
        assert!(!standing.hello_owed("sib", None));
        assert!(standing.hello_owed("sib", Some(epoch(1))));
    }
}

#[cfg(test)]
mod inventory {
    use serde_json::json;

    /// The receive loop's regression suite moved with the loop. Names are part
    /// of the contract: a relocation that silently drops one (or a suite) must
    /// fail here, not be hidden by unrelated new tests elsewhere.
    const RECEIVE_LOOP_TESTS: &[&str] = &[
        "a_grant_or_last_revoke_is_announced_on_live_links",
        "older_version_only_when_no_peer_ran_a_ceremony",
        "a_code_is_consent_and_nothing_else_is",
        "the_receive_help_promises_what_the_code_path_does",
        "a_code_receive_ends_after_its_files_even_while_the_browser_stays_connected",
        "nothing_arrived_at_the_deadline_is_a_timeout",
        "a_received_file_beats_the_deadline",
        "no_deadline_means_no_deadline",
        "accepts_only_a_well_formed_sha256",
        "compares_digest_hex_case_insensitively_and_requires_a_digest",
        "driver_setup_failure_returns_without_a_process_exit",
        "the_library_engine_drives_the_real_receive_dispatch",
        "driver_pre_cancel_is_local_and_returns_after_cleanup",
        "cleanup_stops_a_started_watchdog_before_tasks_and_flush",
        "cancellation_then_cleanup_stops_a_started_watchdog",
        "cleanup_awaits_a_gated_blocking_writer_before_flush",
        "writer_reaping_joins_finished_tasks_and_keeps_running_ones",
        "verify_retry_joins_stream_writers_before_reset",
        "file_end_claims_after_the_last_writer_drained_first",
        "file_end_defers_to_the_last_writer_and_it_emits_once",
        "completion_gate_rearms_after_a_verify_retry",
        "file_end_and_last_writer_emit_one_maybe_complete_when_both_see_zero",
        "sync_task_reaping_and_cleanup_join_owned_servers",
        "daemon_skips_a_failed_peer_step",
        "one_shot_keeps_the_error_unchanged",
        "a_skipped_step_is_logged_to_the_sink",
        "success_passes_through",
        "an_unfronted_question_reaches_the_sink_once",
        "park_budget_bounds",
        "sweep_arms_cover_fire_and_each_stale_way",
        "challenge_hold_expires_at_its_deadline",
        "settle_timeout_reason_names_the_bound",
        "the_redrive_never_overturns_a_final_deny",
        "a_deny_about_missing_proof_still_parks",
        "a_policy_decline_carries_its_reason",
    ];

    #[test]
    fn unserved_forward_and_sync_opens_are_named_closes() {
        let forward = json!({ "type": "l2-open", "sid": 0x8000_0042u32 });
        let close = super::unserved_open_close(&forward, crate::refusal::TUNNEL_OFF_REASON)
            .expect("a valid forward sid must get a close");
        assert_eq!(close["type"], "l2-close");
        assert_eq!(close["sid"], 0x8000_0042u32);
        assert!(close["err"]
            .as_str()
            .is_some_and(|reason| reason.contains("tunnelling is off")));

        let sync = json!({ "type": "sync-open", "sid": 0x8000_0043u32 });
        let (sid, close) = crate::recv::servers::sync_unavailable_close(&sync)
            .expect("a valid sync sid must get a close");
        assert_eq!(sid, 0x8000_0043u32);
        assert_eq!(close["type"], "l2-close");
        assert!(close["err"]
            .as_str()
            .is_some_and(|reason| reason.contains("sync")));
    }

    #[test]
    fn unserved_mount_open_is_a_named_close_without_l2() {
        // A Core-like reduced host has l2_enabled=false. The mount-open arm
        // must still answer with a valid sid and a named reason.
        let open = json!({ "type": "mount-open", "sid": 0x8000_0041u32 });
        let close = super::unserved_open_close(&open, "mount serving is off in this core profile")
            .expect("a valid sid must get a close");
        assert_eq!(close["type"], "l2-close");
        assert_eq!(close["sid"], 0x8000_0041u32);
        assert!(close["err"]
            .as_str()
            .is_some_and(|reason| reason.contains("mount serving is off")));
        // A malformed open has no stream to close; it is not fabricated.
        assert!(super::unserved_open_close(&json!({ "type": "mount-open" }), "x").is_none());
    }

    #[test]
    fn fleet_presence_is_disabled_without_a_verifier() {
        #[cfg(not(feature = "fleet"))]
        assert!(!super::fleet_presence_allowed(true));
        #[cfg(feature = "fleet")]
        assert!(super::fleet_presence_allowed(true));
        assert!(!super::fleet_presence_allowed(false));
    }

    #[test]
    fn every_receive_loop_test_is_present_once() {
        let source = include_str!("dispatch.rs");
        assert_eq!(RECEIVE_LOOP_TESTS.len(), 35, "the base suite has 35 tests");
        let mut seen = std::collections::HashSet::new();
        for name in RECEIVE_LOOP_TESTS {
            assert!(seen.insert(*name), "duplicate inventory name {name}");
            let needle = format!("fn {name}(");
            assert!(
                source.matches(&needle).count() == 1,
                "receive-loop test {name} is missing or duplicated"
            );
        }
    }
}

#[cfg(all(test, feature = "mesh"))]
mod l3_start_state_tests {
    use super::*;

    /// The state a sibling reads WHILE a slow start is in flight. It must be
    /// `starting`, published before the (here simulated) slow call, not the old
    /// `down` and not a premature `ready`.
    #[test]
    fn starting_is_published_before_a_slow_start_completes() {
        let mut published: Vec<String> = Vec::new();
        let status = l3_start_begin(L3Mode::Auto, &mut |text| published.push(text.to_string()));
        assert_eq!(status.state, "starting");
        assert_eq!(published.len(), 1, "exactly one starting report before the call");
        let v: Value = serde_json::from_str(&published[0]).unwrap();
        assert_eq!(v["state"], "starting");
        assert_eq!(v["mode"], "kernel", "Auto is attempting the kernel plane first");
        assert!(v.get("reason").is_none(), "starting is not a failure");

        // Stand in for a slow host.l3_start: no ready/down has been published,
        // so addr/expose still see `starting`.
        std::thread::sleep(Duration::from_millis(25));
        assert_eq!(published.len(), 1);
        assert_eq!(
            serde_json::from_str::<Value>(&published[0]).unwrap()["state"],
            "starting"
        );

        // The ready transition is a LATER report, and only that one is ready.
        let ready = L3Status::ready("userspace");
        published.push(serde_json::to_string(&ready).unwrap());
        assert_eq!(
            serde_json::from_str::<Value>(published.last().unwrap()).unwrap()["state"],
            "ready"
        );
    }
}


/// Route ownership for the local-discovery guard: every paired device's
/// recorded overlay addresses plus the overlay's live table.
async fn lan_ownership(
    ports: &RecvPorts,
    l3: Option<&std::sync::Arc<dyn MeshTunnel>>,
    devices: &[(String, String)],
) -> crate::lan_glue::Ownership {
    let stored: Vec<(String, Option<String>, Option<String>)> = devices
        .iter()
        .map(|(n, _)| {
            let (v6, v4) = ports.store.devices_overlay(n);
            (n.clone(), v6, v4)
        })
        .collect();
    let live: Vec<(String, std::net::IpAddr)> = match l3 {
        Some(m) => m.peers_with_transport().await.into_iter().map(|(n, ip, _)| (n, ip)).collect(),
        None => Vec::new(),
    };
    crate::lan_glue::Ownership::build(stored, live)
}

#[cfg(test)]
mod pair_grant_tests {
    use crate::host::NoLog;
    use crate::shell_gate::SiblingFacts;
    use crate::shell_gate::pair_fixture::{PID, PairHost, pair_conn};
    use std::sync::Arc;

    /// Pairwise-first, through the real `file-offer` transfer gate the receive
    /// loop calls: under authoritative, a transfer grant this device gave its
    /// pair (the pairing default) admits the offer with no owner-signed grant,
    /// and with no record grant, or a local transfer deny, it is refused. Pins
    /// the `pair_facts(...).apply` line in `file_offer_transfer_gate`.
    #[tokio::test]
    async fn a_pair_record_transfer_grant_admits_a_file_offer_under_authoritative() {
        let host = Arc::new(PairHost::default());
        let (mut conn, _far) = pair_conn(host.clone()).await;
        let offer = |conn: &mut crate::conn::Conn| {
            super::file_offer_transfer_gate(
                conn,
                PID,
                &SiblingFacts::default(),
                false,
                true,
                true,
                true,
                "phone",
                &NoLog,
            )
            .0
        };
        assert!(!offer(&mut conn), "no record grant: the empty signed store refuses");
        host.grant("transfer");
        assert!(offer(&mut conn), "a pair transfer grant must admit under authoritative");
        host.denies.lock().unwrap().insert("transfer".into());
        assert!(!offer(&mut conn), "a local transfer deny outranks the grant");
    }
}

#[cfg(test)]
mod code_stream_tests {
    use super::{
        apply_code_stream_action, code_stream_action, take_streams_of, CodeStreamAction,
        CodeStreamEvent,
    };
    use crate::recv::IncomingFile;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64};
    use std::sync::Arc;

    const EVENTS: [CodeStreamEvent; 5] = [
        CodeStreamEvent::Ready,
        CodeStreamEvent::Chunk,
        CodeStreamEvent::FileEnd,
        CodeStreamEvent::Completion,
        CodeStreamEvent::Cancel,
    ];

    #[test]
    fn a_code_transfer_event_acts_only_on_the_covered_link() {
        use crate::conn::CodeContinuation::{Holds, Lost, NoLink};
        for e in EVENTS {
            assert_eq!(code_stream_action(true, true, true, Some(Holds), e), CodeStreamAction::Continue, "{e:?}");
            assert_eq!(code_stream_action(true, true, true, Some(Lost), e), CodeStreamAction::Retire, "{e:?}");
            assert_eq!(code_stream_action(true, true, false, Some(Lost), e), CodeStreamAction::Ignore, "{e:?}");
            assert_eq!(code_stream_action(true, true, false, Some(NoLink), e), CodeStreamAction::Ignore, "{e:?}");
            assert_eq!(code_stream_action(true, false, true, None, e), CodeStreamAction::Ignore, "{e:?}");
            assert_eq!(code_stream_action(false, false, false, None, e), CodeStreamAction::Continue, "{e:?}");
            assert_eq!(code_stream_action(false, true, false, Some(Lost), e), CodeStreamAction::Continue, "{e:?}");
            let no_link = code_stream_action(true, true, true, Some(NoLink), e);
            if e == CodeStreamEvent::Completion {
                assert_eq!(no_link, CodeStreamAction::Continue);
            } else {
                assert_eq!(no_link, CodeStreamAction::Ignore, "{e:?}");
            }
        }
    }

    #[test]
    fn retiring_takes_only_that_peers_streams() {
        let mut by_sid: HashMap<(String, u32), &str> = HashMap::new();
        by_sid.insert(("sid-s1".into(), 1), "s1-a");
        by_sid.insert(("sid-s1".into(), 3), "s1-b");
        by_sid.insert(("sid-other".into(), 1), "other");
        let mut taken = take_streams_of(&mut by_sid, "sid-s1");
        taken.sort();
        assert_eq!(taken, vec!["s1-a", "s1-b"]);
        assert!(!by_sid.keys().any(|(p, _)| p == "sid-s1"));
        assert_eq!(by_sid.len(), 1);
        assert!(take_streams_of(&mut by_sid, "sid-s1").is_empty());
    }

    /// An in-flight stream with `bytes` already written to its `.part`.
    fn incoming(part_path: &PathBuf, bytes: &[u8]) -> IncomingFile {
        std::fs::write(part_path, bytes).expect("write fixture part");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(part_path)
            .expect("open fixture part");
        IncomingFile {
            id: "id-1".into(),
            name: "f.bin".into(),
            size: bytes.len() as u64 * 2,
            received: Arc::new(AtomicU64::new(bytes.len() as u64)),
            ranges: Arc::new(std::sync::Mutex::new(vec![(0, bytes.len() as u64)])),
            file: Arc::new(file),
            part_path: part_path.clone(),
            full: None,
            inflight: Arc::new(AtomicI64::new(0)),
            end_seen: Arc::new(AtomicBool::new(false)),
            completion: Arc::new(crate::recv::CompletionGate::default()),
            ack_sid: 0,
            last_tick: 0,
            bar: Box::new(crate::present::NoBar),
            write_err: Arc::new(std::sync::Mutex::new(None)),
            stdout: None,
            sender: None,
            accepted_on: None,
        }
    }

    fn part_in_temp(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("code-stream-{tag}-{}-{nanos}.part", std::process::id()))
    }

    #[tokio::test]
    async fn applying_the_action_keeps_or_retires_the_stream() {
        use crate::conn::CodeContinuation::{Holds, Lost, NoLink};
        let log = crate::host::NoLog;
        let mine = part_in_temp("mine");
        let other = part_in_temp("other");
        let mut by_sid: HashMap<(String, u32), IncomingFile> = HashMap::new();
        by_sid.insert(("sid-s1".into(), 1), incoming(&mine, b"abcd"));
        by_sid.insert(("sid-x".into(), 1), incoming(&other, b"wxyz"));

        // Holds: every event acts; the stream stays.
        for e in EVENTS {
            let action = code_stream_action(true, true, true, Some(Holds), e);
            assert!(apply_code_stream_action(action, &mut by_sid, "sid-s1", &log, e).await.unwrap());
        }
        assert!(by_sid.contains_key(&("sid-s1".to_string(), 1)));

        // NoLink: a completion finishes; chunk and file-end are not acted on.
        let action = code_stream_action(true, true, true, Some(NoLink), CodeStreamEvent::Completion);
        assert!(apply_code_stream_action(action, &mut by_sid, "sid-s1", &log, CodeStreamEvent::Completion)
            .await
            .unwrap());
        for e in [CodeStreamEvent::Chunk, CodeStreamEvent::FileEnd] {
            let action = code_stream_action(true, true, true, Some(NoLink), e);
            assert!(!apply_code_stream_action(action, &mut by_sid, "sid-s1", &log, e).await.unwrap());
        }
        assert!(by_sid.contains_key(&("sid-s1".to_string(), 1)));

        // Lost on a file-cancel: the transfer ends before the cancel runs; the
        // stream is released and its `.part` is kept with its bytes.
        let action = code_stream_action(true, true, true, Some(Lost), CodeStreamEvent::Cancel);
        assert!(apply_code_stream_action(action, &mut by_sid, "sid-s1", &log, CodeStreamEvent::Cancel)
            .await
            .is_err());
        assert!(!by_sid.contains_key(&("sid-s1".to_string(), 1)));
        assert_eq!(std::fs::read(&mine).expect("the .part is kept"), b"abcd");
        assert!(by_sid.contains_key(&("sid-x".to_string(), 1)));

        let _ = std::fs::remove_file(&mine);
        let _ = std::fs::remove_file(&other);
    }
}

/// The signer rule, held at the call sites themselves (CONTRACT.md, "Link
/// channel binding": the signer uses the PEER's nonce, the verifier its own).
/// A hello or announce signed over OUR nonce verifies here and fails at the
/// peer, whose Err arm then drops the link. This reads this file's source, so
/// it fails if any signing site, including the answering hello in the verified
/// arm and the re-announce after it, takes its binding from anywhere but
/// `signing_binding` over the peer's nonce map. The needles are built with
/// `concat!` so this module never matches itself.
#[cfg(test)]
mod signing_call_sites {
    /// This file, cut just before this module, so the scans below cannot
    /// match their own needles, test names or messages.
    const FULL: &str = include_str!("dispatch.rs");
    fn src() -> &'static str {
        let end = FULL.find(concat!("mod signing", "_call_sites")).expect("this module");
        &FULL[..end]
    }
    const HELLO: &str = concat!("make_fleet", "_hello(");
    const ANNOUNCE: &str = concat!("make", "_announce(");
    const SIGN_VAR: &str = concat!("&sign", "_cb");
    const BOUND: &str = concat!("Some(sign", "_cb)");
    const SIGNING_CALL: &str = concat!("signing", "_binding(");
    const SIGNING_FN: &str = concat!("fn signing", "_binding(");
    const THEIRS: &str = concat!("&bind", "_theirs");
    const OURS: &str = concat!("bind", "_ours");
    const NONCE_ARM: &str = concat!("Some(\"l3", "-nonce\") =>");
    const ACCEPT: &str = concat!("accept_peer", "_nonce(");
    const STORE_THEIRS: &str = concat!("bind_theirs", ".insert(");
    const HELLO_ARM: &str = concat!("Some(fleet::", "HELLO) =>");
    const OWN_GUARD: &str = concat!("is_own", "_device(");
    // Admission in the hello arm goes through `admit_verified_fleet_hello`,
    // which is the only caller of `admit_fleet` in this file.
    const ADMIT: &str = concat!("admit_verified", "_fleet_hello(");
    const ADMIT_FLEET: &str = concat!("admit", "_fleet(");
    const ADMIT_FN: &str = concat!("fn admit_verified", "_fleet_hello(");
    const ANN_VERIFIES: [&str; 2] = [concat!("pending.verify", "(&cb)"), concat!("ann.verify", "(&cb)")];
    const ACCEPT_SEQ: &str = concat!("accept", "_seq(");

    fn squash(s: &str) -> String {
        s.chars().filter(|c| !c.is_whitespace()).collect()
    }

    /// The argument list of the call whose `(` ends at `open`.
    fn call_args(src: &str, open: usize) -> &str {
        let mut depth = 0usize;
        for (i, c) in src[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return &src[open + 1..open + i];
                    }
                }
                _ => {}
            }
        }
        &src[open..]
    }

    #[test]
    fn every_signing_site_signs_over_the_peer_binding() {
        let mut sites = 0;
        for needle in [HELLO, ANNOUNCE] {
            for (at, _) in src().match_indices(needle) {
                let args = squash(call_args(src(), at + needle.len() - 1));
                assert!(
                    args.starts_with(SIGN_VAR),
                    "a signing call signs over `{args}`, not the peer-nonce binding (`sign_cb`)"
                );
                sites += 1;
            }
        }
        // Non-vacuous: the known sites are the ChannelReady hello and announce,
        // the l3-nonce answer's hello and announce, the verified arm's
        // answering hello and its re-announce.
        assert!(sites >= 6, "found only {sites} signing sites");
    }

    #[test]
    fn every_sign_cb_comes_from_signing_binding_over_the_peer_nonce_map() {
        let flat = squash(src());
        let mut bound = 0;
        for (at, _) in flat.match_indices(BOUND) {
            let rest = &flat[at + BOUND.len()..];
            let rest = rest.strip_prefix('=').unwrap_or("");
            assert!(
                rest.starts_with(SIGNING_CALL),
                "a `sign_cb` is bound from something other than signing_binding: {}",
                rest.chars().take(80).collect::<String>()
            );
            bound += 1;
        }
        assert!(bound >= 5, "found only {bound} sign_cb bindings");
        for (at, _) in src().match_indices(SIGNING_CALL) {
            if src()[..at].ends_with("fn ") {
                continue;
            }
            let args = call_args(src(), at + SIGNING_CALL.len() - 1);
            assert!(args.contains(THEIRS), "signing_binding called without the peer-nonce map: {args}");
            assert!(!args.contains(OURS), "signing_binding called with OUR nonce map: {args}");
        }
    }

    /// The l3-nonce arm refuses a challenge we issued BEFORE it can store it
    /// as the peer's, and logs the stable reason.
    #[test]
    fn a_reflected_challenge_is_refused_before_it_is_stored() {
        let arm = src().find(NONCE_ARM).expect("l3-nonce arm");
        let guard = arm + src()[arm..].find(ACCEPT).expect("reflection guard in the l3-nonce arm");
        let store = arm + src()[arm..].find(STORE_THEIRS).expect("peer nonce stored");
        assert!(guard < store, "the reflection guard must run before the nonce is stored");
        let logged = &src()[guard..store];
        assert!(logged.contains("REFLECTED_CHALLENGE"), "the refusal is logged with its stable reason");
    }

    /// The fleet-hello arm refuses a hello carrying our own key BEFORE any
    /// admission.
    #[test]
    fn our_own_key_is_refused_before_admission() {
        let arm = src().find(HELLO_ARM).expect("fleet-hello arm");
        let guard = arm + src()[arm..].find(OWN_GUARD).expect("own-key guard in the fleet-hello arm");
        let admit = arm + src()[arm..].find(ADMIT).expect("admission in the fleet-hello arm");
        assert!(guard < admit, "the own-key guard must precede admission");
        // And nothing in this file admits a link any other way: the one
        // `admit_fleet` call is inside the admission function.
        let f = src().find(ADMIT_FN).expect("the admission function");
        let body = &src()[f..];
        let body = &body[..body.find("\n}\n").expect("function end")];
        let calls: Vec<usize> = src().match_indices(ADMIT_FLEET).map(|(i, _)| i).collect();
        assert_eq!(calls.len(), 1, "admission happens outside the admission function");
        assert!(body.contains(ADMIT_FLEET), "the admission function does not admit");
        assert!(calls[0] > f && calls[0] < f + body.len());
    }

    /// Every verified announce is checked against our own overlay key before
    /// its sequence is accepted and a route can be installed.
    #[test]
    fn an_announce_carrying_our_own_key_is_dropped_before_routing() {
        let mut sites = 0;
        for needle in ANN_VERIFIES {
            for (at, _) in src().match_indices(needle) {
                let seq = at + src()[at..].find(ACCEPT_SEQ).expect("sequence check after verify");
                assert!(
                    src()[at..seq].contains(OWN_GUARD),
                    "an announce verified at byte {at} reaches accept_seq without the own-key refusal"
                );
                sites += 1;
            }
        }
        assert_eq!(sites, 2, "both announce verification sites are covered");
    }

    #[test]
    fn signing_binding_reads_the_peer_nonce_map() {
        let at = src().find(SIGNING_FN).expect("signing_binding exists");
        let body = &src()[at..];
        let body = &body[..body.find("\n}\n").expect("function end")];
        assert!(body.contains("theirs.get(pid)"));
        assert!(!body.contains("ours"));
    }
}

/// Every fleet direct arm in the serving loop goes through the pair-link
/// rule. Checking the rule alone proved nothing about the call sites: a site
/// that computed its own inputs (or skipped the check) could arm a fleet
/// direct over a live pair link while the unit tests stayed green.
#[cfg(test)]
mod fleet_arm_wiring_tests {
    const FULL: &str = include_str!("dispatch.rs");

    /// The production source: everything before this module, so no needle
    /// can match this module's own text.
    fn src() -> &'static str {
        let end = FULL.find(concat!("mod fleet_arm_", "wiring_tests")).expect("this module");
        &FULL[..end]
    }

    #[test]
    fn every_fleet_arm_checks_the_pair_link_first() {
        let arm = concat!(".start_direct", "_fleet(");
        let guard = concat!("fleet_arm_blocked_by", "_pair_link(&conn, ");
        let src = src();
        let sites: Vec<usize> = src.match_indices(arm).map(|(i, _)| i).collect();
        assert_eq!(sites.len(), 3, "the fleet arm sites changed; re-check this rule");
        for at in sites {
            // Back up to a char boundary: the source is not all ASCII.
            let mut lo = at.saturating_sub(2500);
            while !src.is_char_boundary(lo) {
                lo += 1;
            }
            let before = &src[lo..at];
            let g = before.rfind(guard).unwrap_or_else(|| {
                panic!("a fleet arm at byte {at} is not behind the pair-link rule")
            });
            assert!(
                !before[g..].contains(arm),
                "a fleet arm at byte {at} borrows another site's pair-link check"
            );
        }
        // The rule's inputs are read in exactly one place: the helper.
        assert_eq!(
            src.matches(concat!("fleet_arm_skips", "_pair_link(trusted")).count(),
            1,
            "a site reads the link for the pair-link rule on its own"
        );
    }
}

/// A control message's `type`, the finer label for the loop budget's report.
/// Called only by a test-hooks build (`LoopBudget::detail` never runs it in
/// production).
fn control_type(ev: &Ev) -> Option<String> {
    match ev {
        Ev::Control(_, v) | Ev::LocalControl(_, v) => {
            v.get("type").and_then(|t| t.as_str()).map(str::to_owned)
        }
        Ev::Sourced { inner, .. } => control_type(inner),
        _ => None,
    }
}

/// Chaos finding b5980957f8: the C30 state ping awaited each link's control
/// write inline in the `reap` phase, and a write against a link behind a
/// partition parked all three daemons 1.4 to 2.0 s.
#[cfg(test)]
mod state_ping_off_loop_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// A link whose control write never completes, as one behind a partition.
    struct Wedged(AtomicUsize);

    #[async_trait::async_trait]
    impl Transport for Wedged {
        async fn send_control(&self, _msg: &Value) -> Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> Result<()> {
            Ok(())
        }
        async fn flush(&self) -> Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1024
        }
        fn is_dead(&self) -> bool {
            false
        }
        fn force_close(&self) {}
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    #[tokio::test]
    async fn a_wedged_link_never_holds_the_state_ping_caller() {
        let wedged = Arc::new(Wedged(AtomicUsize::new(0)));
        let t: Arc<dyn Transport> = wedged.clone();
        let mut inflight = HashMap::new();
        let started = Instant::now();
        spawn_state_ping(&mut inflight, "sid-a", t.clone(), json!({ "type": "state" }));
        spawn_state_ping(&mut inflight, "sid-b", t.clone(), json!({ "type": "state" }));
        let waited = started.elapsed();
        assert!(waited < Duration::from_millis(50), "the state ping held its caller {waited:?}");
        tokio::time::timeout(Duration::from_secs(5), async {
            while wedged.0.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the pings were never sent");
        // While a link's ping is still in flight it gets no second one.
        spawn_state_ping(&mut inflight, "sid-a", t.clone(), json!({ "type": "state" }));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(wedged.0.load(Ordering::SeqCst), 2, "a wedged link was pinged twice at once");
        // The bound still ends a wedged ping, and the next tick pings again.
        tokio::time::timeout(STATE_PING_BOUND + Duration::from_secs(3), async {
            while !inflight["sid-a"].is_finished() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("a wedged ping outlived its bound");
        spawn_state_ping(&mut inflight, "sid-a", t, json!({ "type": "state" }));
        tokio::time::timeout(Duration::from_secs(5), async {
            while wedged.0.load(Ordering::SeqCst) < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the next tick did not ping again");
    }
}
