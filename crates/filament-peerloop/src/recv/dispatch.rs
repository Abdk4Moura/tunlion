use crate::link_manager::liveness::writable;
use crate::adoption::AdoptSource;
use crate::conn::{
    CodeAuthorityCache, CodeContinuation, Conn, DigestSurface, Presence, Promotion, Rung,
};
use crate::consent::REQUEST_WITHDRAWN;
use crate::control::{Req, ReqKind};
use crate::daemon_ctl::sshd_listening;
use crate::driver::DriverOutcome;
use crate::host::{HostServices, Level, LogSink, StorageFailure, Tone};
use crate::l2::{self, Mux};
use crate::limits::MAX_ATTEMPTS;
#[cfg(feature = "mesh")]
use crate::mesh::{
    accept_advertised, host_overlay_mode, l3_mode_word, sanitize_host,
    L3Mode, L3Status, OverlayPreference, RouteAcceptance, IFNAME,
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

// The loop's helpers, by concern. Each submodule reads this module's imports
// (`use super::*`). Everything that was public here is re-exported below at
// the same path; what was private is `pub(super)`, the same reach as before
// (this module and its submodules).
mod announce_gate;
mod binding;
mod code_stream;
mod completion;
mod fleet_link;
mod gates;
mod handlers;
mod offers;
mod outcome;
pub(crate) mod park;
mod phases;
mod recv_loop;
mod state;
mod devices_scan;
mod held_reads;
mod store_lane;
mod tasks;

use binding::*;
use code_stream::*;
use completion::*;
use fleet_link::*;
use gates::*;
use outcome::*;
use recv_loop::*;
use store_lane::*;
use tasks::*;

pub use binding::{mac_eq, proof_for};
pub use fleet_link::{
    admit_verified_fleet_hello, fleet_arm_allowed, fleet_arm_blocked_by_pair_link, fleet_arm_skips_pair_link, owed_arm_step,
    retire_quiet_superseded, retire_superseded_daemon_links, ridden_links, OwedArm, OwedStep, Superseded,
    fleet_presence_allowed, fleet_standing_after_rotation, link_epoch, linked_fleet_offer_action, redial_offer_binding, LinkedFleetOffer,
};
pub(crate) use gates::{consented_identity_peer, file_offer_gate};
pub use gates::{offer_has_consent, overlay_key_refused, refuse_forgotten_dial};
pub use offers::{offer_question, resume_replaces_own_stream, stdout_streams_of_transfer, transfer_moved_link, Lingering};
pub use outcome::{
    cancelled, note_version_refusal, quiet_exit_reason, receive_timed_out, receive_timeout_failure, recv_pake_expired_message,
    validate_expect_sha256, DispatchFailure, DispatchFailureKind,
};
pub(crate) use park::SweepArm;
pub use park::{
    deny_is_proof_attributable, hold_expired, park_budget_ok, park_on_deny, refused_decline_msg, settle_timeout_reason,
    sweep_arm, ParkKind, ParkedOpen,
};
pub use state::{
    drop_cut_hold, proven_hold_registered, release_withheld_at_deadline, settle_proven_hold, CompletionInFlight, DeferredControl,
    ProvenHolds, RecvState, WithheldReady,
};
pub(crate) use tasks::SyncTask;
pub use tasks::{report_sync_join, RecvCleanup};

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

// #161: how long the offer waits for identity to resolve before deciding.
// Identity resolution normally settles in well under a second on a working
// link; the window exists so a revoked device's cert (which resolves via
// the challenge) reaches the gate's absolute Deny before the offer is
// decided. A peer whose identity does not resolve within the window is
// decided by the normal gate, which is the documented residual - see
// PROVEN_CHALLENGE_DEADLINE, which must stay in lockstep with this so the
// challenge's entry does not expire and let a re-issue clobber the nonce.
const RECV_IDENTITY_HOLD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

// Memory bound: a crowded room cannot blow us up. We mint at most this many
// concurrent candidate ceremonies; further candidates are ignored (the real
// sender is, in practice, among the first to share the room with the claimer).
const RECV_MAX_CANDIDATES: usize = 8;

async fn recv_run(
    server: &str,
    mut code: Option<String>,
    dir: PathBuf,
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
    // M-1: optional non-root account the web-shell/ssh PTY is dropped to. `None`
    // means the PTY runs as the up-process user (documented root risk).
    shell_user: Option<String>,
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
    // A daemon never serves state this build cannot read: it would run on a
    // half-read identity and take every device it cannot place for a cut one.
    if let Some(line) =
        crate::access_store::state_refusal(&host.config_dir(), crate::access_store::StateCheck::Verified)
    {
        bail!("{line}");
    }
    // Removal forgets: records of devices the owner removed before this
    // build forgot them on arrival are dropped once, at start.
    if daemon {
        let dir = host.config_dir();
        if crate::access_store::PersistentAccessStore::exists(&dir) {
            let forgot = crate::access_store::PersistentAccessStore::open_shared(&dir)
                .and_then(|ps| crate::recv::store::DeviceStore::open(&dir).forget_all_removed(&ps, crate::access_store::now_utc_secs()));
            match forgot {
                Ok(0) => {}
                Ok(n) => log.note(&format!("forgot {n} record(s) of removed devices")),
                Err(e) => log.note(&format!("could not forget the records of removed devices: {e:#}")),
            }
        }
    }
    let opened_flow = !daemon
        && ports.env.interactive_allowed
        && (code.is_none() || ports.env.interactive_requested);
    let to_stdout = output.as_deref() == Some("-");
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
    let (tx, rx) = mpsc::unbounded_channel::<Ev>();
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
    let sio = if lan_on {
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

    let paired = code.is_some();
    // Set when the sender cancels a transfer because it could not read its own
    // source (`file-cancel`). A one-shot receive then ends saying so, instead of
    // holding the line for a sender that has already given up.
    let sender_cancelled: Option<String> = None;
    // For the give-up message: a code works once, so "re-run with the code"
    // can never resume anything, and only the partials THIS receive started
    // are ours to report (or to clean up when they hold nothing).
    let code_claimed = code.is_some();
    let session_parts: Vec<crate::recv::transfer_truth::SessionPart> = Vec::new();
    // C24: at most one typed claim in flight, a second typed code while one
    // is pending was silently dropped in live use; now it queues a message.
    let claim_in_flight = false;
    // The listening room, released while a typed claim is in flight (see
    // `Session::release_room_for_claim`) and restored if the claim fails.
    let claim_held_room: Option<String> = None;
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
        unknown_sid_last_close: HashMap::new(),
        verdict_bad: Default::default(),
        completing: HashMap::new(),
        verify_fails: HashMap::new(),
        completed: 0usize,
        ever_received: false,
        pending: Default::default(),
        pending_proven: Arc::new(Mutex::new(HashMap::new())),
        ready_withheld: Default::default(),
        question_open: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        question_shown: Instant::now(),
        recv_pending_offers: HashMap::new(),
        recv_cers: HashMap::new(),
        recv_deadlines: HashMap::new(),
        parking: Vec::new(),
    });
    // The fleet meeting point is the mesh's own (fleet_rv_of), written before
    // the subscription below is built from it: a daemon whose `fleet.rv` was
    // missing, or minted after it started, never joined the fleet channel and
    // held no direct-QUIC link to a sibling.
    if cfg!(feature = "fleet") {
        let _ = crate::recv::store::DeviceStore::open(host.config_dir()).sync_mesh_fleet_rv();
    }
    let devices = host.secret_holders(); // channel -> identity lookup for proofs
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
            devices.iter().map(|(_, s)| s).map(|s| host.channel_of(s)),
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
    let identity_nonces: HashMap<String, ([u8; 32], Instant, [u8; 32])> = HashMap::new();
    let recv_pending_direct: HashMap<
        String,
        (Vec<String>, Option<String>, Option<String>),
    > = HashMap::new();
    // #161: first-offer hold start times per peer. On the typed-code path the
    // buffered offer is replayed at PAKE confirm, BEFORE DirectReady issues the
    // 0x02 identity challenge, so the first offer always arrives with identity
    // unresolved. The offer is held (re-injected) while identity resolution is
    // pending, bounded by RECV_IDENTITY_HOLD_DEADLINE from first sight so a
    // ceremony that never resolves cannot wedge the transfer.
    let recv_identity_hold: HashMap<String, filament_transport::clock::Instant> = HashMap::new();
    // Last time the held identity challenge was re-sent. The first copy can
    // race the peer's control channel becoming ready (measured on a room
    // transfer: the challenge was issued at ChannelReady but the sender had not
    // installed the link yet), and a lost challenge must not turn into a
    // fail-closed refusal. Re-sending the SAME nonce is idempotent.
    let recv_identity_resent: HashMap<String, filament_transport::clock::Instant> = HashMap::new();
    let recv_pake_done = code.is_none(); // only the code path runs the PAKE
    // Said once: the confirmed sender's link was rebuilt, so this code covers
    // nothing on it any more (see `Conn::holds_code_authority`).
    let recv_code_rebuilt_said = false;
    // See `Conn::code_continuation`.
    let code_authority_cache = CodeAuthorityCache::default();
    let recv_pake_budget = ports.env.pair_grace;
    // Overall bound: once we are matched into the sender's room, SOMEONE must
    // authenticate within this window or the whole `recv` fails loudly. Per-peer
    // budgets only drop individual mis-latch candidates; this is the backstop for
    // a genuinely absent / old sender. Armed on the first candidate channel.
    let recv_pake_overall_deadline: Option<Instant> = None;
    // Did ANY peer send PAKE traffic? A peer that runs a ceremony is a current
    // build, so the "older version" message is only true when none did.
    let recv_pake_heard = false;
    let recv_old_peer = false;
    // #211: the control socket must be ACCEPTING before "tunlion up" is printed.
    // A sibling `mint` can race the bind and silently fail to arm otherwise.
    // Create the control channel here (before the banner) and spawn the server
    // with a readiness signal the banner awaits. `ctl_tx` is held for the loop's
    // life so `ctl_rx` stays open (recv pends, never spins) even when we are not
    // the daemon and `serve` was not spawned.
    let (ctl_tx, ctl_rx) = mpsc::unbounded_channel::<Req>();
    let mut ctl_ready: Option<tokio::sync::oneshot::Receiver<()>> = None;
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
            sess.join(&sio, &solo).await;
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
                log.debug("enrollment closed (no armed keys: mint or arm a join-key to open)");
            }
            let enroll = if ports.identity.is_armed() {
                host.owner_pub()
                    .map(|pub_bytes| ports.identity.enroll_channel(&pub_bytes))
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
            let mut c = crate::session::subscription_order(
                enroll,
                fleet,
                devices.iter().map(|(_, s)| s).map(|s| host.channel_of(s)),
            );
            let cfg_dir = host.config_dir();
            if !cfg_dir.as_os_str().is_empty()
                && crate::access_store::PersistentAccessStore::exists(&cfg_dir)
            {
                if let Ok(ps) = crate::access_store::PersistentAccessStore::open_shared(&cfg_dir) {
                    let now = crate::access_store::now_utc_secs();
                    let self_k = host.device_pubkey_bytes();
                    if let Some(mesh_ch) = crate::authkey_access::mesh_channel(ps.store()) {
                        if !c.contains(&mesh_ch) {
                            c.insert(0, mesh_ch);
                        }
                    }
                    for ak_ch in crate::authkey_access::active_authkey_channels(
                        ps.store(),
                        self_k.as_ref(),
                        ps.local_state(),
                        now,
                    ) {
                        if !c.contains(&ak_ch) {
                            c.insert(0, ak_ch);
                        }
                    }
                }
            }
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
            sess.join(&sio, &room).await;
            // C12: announce on every known device's presence channel
            if !devices.is_empty() {
                let chans: Vec<String> = devices.iter().map(|(_, s)| s).map(|s| host.channel_of(s)).collect();
                log.say(&format!("watching for {} known device(s)", devices.len()));
                sess.emit(&sio, "subscribe", json!({ "channels": chans }))
                    .await;
            }
        }
    }

    // L2 acceptor posture (computed here so it also gates the direct-QUIC path).
    // A daemon serves the acceptor; who may open what is the access engine's
    // decision per open. A foreground receive serves it only on the
    // TUNLION_L2 opt-in.
    let l2_enabled = daemon || ports.env.l2_forced;

    let conn = cleanup.conn.insert(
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
            // WebRTC peer (glare). For `up --shell` this kills the `tunlion ssh`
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
        let (keys_host, keys_identity) = (host.clone(), ports.identity.clone());
        let keys: std::sync::Arc<dyn Fn() -> Vec<filament_transport::lan::LanKey> + Send + Sync> =
            std::sync::Arc::new(move || crate::lan_glue::keys(keys_host.as_ref(), keys_identity.fleet_rv()));
        let opts = filament_transport::lan::Options {
            serve: true,
            skip: filament_transport::lan::skip(&transport_context),
            membership: filament_transport::lan::membership(&transport_context),
            ..Default::default()
        };
        match filament_transport::lan::LanService::start(&host.config_dir(), opts, keys, None, None, tx.clone()).await {
            Ok(svc) => conn.lan = Some(svc),
            Err(e) => log.say(&log.paint(Tone::Warn, &format!("  local discovery off: {e:#}"))),
        }
    }
    // The daemon's one direct-QUIC socket, on the fixed port (`direct-port`),
    // before any direct attempt so every attempt dials from it and advertises
    // it. A one-shot command binds none and leaves the daemon's port alone.
    if daemon && ports.env.direct_ok {
        match filament_transport::direct::listener::start(&transport_context) {
            Ok(None) => {}
            Ok(Some(p)) => match filament_transport::direct::port::fallback_note(&p) {
                Some(note) => log.say(&log.paint(Tone::Warn, &format!("  {note}"))),
                None => log.note(&format!("tunlion: direct connections use UDP {}", p.port)),
            },
            Err(e) => log.say(&log.paint(
                Tone::Warn,
                &format!("  no fixed direct port ({e:#}); each direct connection uses its own UDP port"),
            )),
        }
    }
    let lan_started = Instant::now();
    let last_lan_dial: Option<Instant> = None;
    // WARM-HOLD: load configured warm-peers at daemon startup
    if daemon {
        conn.load_warm_peers_config();
        // Until the server's first digest says who is online, a request for
        // a device waits for it instead of hearing "no link".
        conn.await_first_presence(Instant::now());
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
    let l3_seen: HashMap<String, Announce> = HashMap::new();
    #[cfg(feature = "mesh")]
    let l3_verified: HashMap<String, [u8; 32]> = HashMap::new();
    // The live state published to siblings. `ready` is set only from the Ok arm
    // of `l3_start`, i.e. only when there is a real endpoint to bind/dial.
    #[cfg(feature = "mesh")]
    let mut l3_status = L3Status::down("none", "L3 has not started");
    #[cfg(feature = "mesh")]
    let mut l3_last_ready: Option<L3Status> = None;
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
                    // Endpoint selection goes through the one overlay-mode
                    // decision: the persisted preference, then this platform's
                    // kernel right as the process has it now.
                    let preference = OverlayPreference::from_setting(
                        host.settings_get_str("l3-mode").as_deref(),
                        std::env::var("TUNLION_L3_USERSPACE").as_deref() == Ok("1"),
                    );
                    let mode = host_overlay_mode(preference);
                    // Publish `starting` BEFORE the endpoint is created. A slow
                    // TUN/Wintun/netstack start otherwise leaves siblings reading
                    // the old `down` (or a stale record) and calling an address
                    // unusable. Only the Ok arm below may turn this into `ready`.
                    l3_status = {
                        let mut report = |text: &str| host.l3_state_report(text);
                        l3_start_begin(mode, &mut report)
                    };
                    match host.l3_start(&cidr, u32::from(filament_transport::direct::L3_MTU), identity, mode).await {
                        Ok(m) => {
                            l3_status = phases::l3_started_status(
                                L3Status::ready(l3_mode_word(m.is_userspace())).with_v4_problem(m.native_v4_problem()),
                                m.l3_live(),
                                &mut l3_last_ready,
                            );
                            if let Ok(text) = serde_json::to_string(&l3_status) {
                                host.l3_state_report(&text);
                            }
                            let addr = m.my_addr().map(|a| a.to_string()).unwrap_or(cidr);

                            // Subnet routes and exit nodes: what this device
                            // serves follows the owner's grants and its own
                            // networks, decided each tick (`l3_serve_rejudge`);
                            // which exit node it uses is the `exit-node` setting.
                            m.set_exit_pref(crate::mesh::route::ExitPref::parse(
                                host.settings_get_str("exit-node").as_deref(),
                            ))
                            .await;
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
                                    "    native tools reach a device by name through `tunlion forward <device>:<port> --socks` (no kernel route in userspace)",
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
                            }
                            // This machine answers to its own name too, from
                            // its one owner (device_name::this_device): the
                            // name the owner signed for it, else its own
                            // name. Read once here, at start, before the loop
                            // runs.
                            if let Some((v6, v4_addr)) = m.identity_addrs() {
                                let key = host.device_pubkey_bytes();
                                let me = crate::device_name::this_device_at(
                                    &host.config_dir(),
                                    ports.env.config_name.clone(),
                                    key,
                                    host.now_secs(),
                                );
                                let my_name = sanitize_host(&me.name(&host.hostname()));
                                // A name the mesh cannot serve takes the key suffix.
                                let my_name = match key {
                                    Some(k) => crate::access_store::servable_name(&my_name, &k),
                                    None => my_name,
                                };
                                log.say(&format!(
                                    "    this machine answers as {my_name} (and {my_name}.<mesh name> once `tunlion set mesh-name` is set)"
                                ));
                                let v4 = Some(v4_addr);
                                m.names_insert("__self__", &my_name, v6, v4).await;
                                m.refresh_names().await;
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
    let l3_status_json = serde_json::to_value(&l3_status)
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
    let last_quiet: Option<Instant> = None;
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
    let digest_epoch_fresh = false;
    let digest_alone = false;
    // C30 phase 3: link mini-sync, state pings every ~10s per link.
    let last_state_ping = Instant::now();
    // The state ping in flight per link (`spawn_state_ping`).
    let state_pings: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
    // Cross-platform `expose` apply: the control socket is unix-only, so on
    // Windows an `expose` in a sibling process could only write expose.json and
    // believe it. Reconcile on a short tick wherever an L3 endpoint exists, and
    // let expose-bound.json be the truth the CLI waits for.
    let last_expose_tick = Instant::now();
    // Refresh the published L3 state every second: a stalled/removed endpoint
    // must downgrade `ready`, and a live one must keep the file fresh enough
    // for `expose --list`/`status` to trust it.
    #[cfg(feature = "mesh")]
    let last_l3_tick = Instant::now();
    // The per-second L3 state refresh is a file write with fsyncs: it runs on
    // a blocking thread, one at a time (see the tick below).
    #[cfg(feature = "mesh")]
    let l3_state_job: Option<tokio::task::JoinHandle<()>> = None;
    // L2 (ssh/TCP tunnel) acceptor: one mux per link, created on the first
    // l2-open seen on that link. `l2_enabled` is computed once above (it also
    // gates the direct-QUIC path); reused here for the mux/cap machinery.
    let l2_muxes: HashMap<String, Arc<l2::Mux>> = HashMap::new();
    // Shell-class opens parked while their link's possession proof is in
    // flight (settle-then-evaluate): re-driven on proof, denied at the
    // settle bound. Bounded (2 per link, 32 per daemon) at park time.
    let parked_opens: Vec<ParkedOpen> = Vec::new();
    // Sweep counter for the settle retry cadence: while an open is parked,
    // every third sweep (about 300ms at the parked tick) re-issues the
    // possession challenge even when a hold is nominally live.
    let settle_ticks: u32 = 0;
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
    // daemon's path). When a sibling `tunlion ssh`/`nc`/`forward` asks to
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
    let pty_bindings: HashMap<String, HashMap<u32, String>> = HashMap::new();
    // web-shell: per-sid resize senders are now owned by each Mux (l2.rs) so they
    // are freed on every teardown path (H-1: closes the prior pty_resizers leak).
    // Bug 5: surface the single-host mDNS wedge hint once after repeated stuck.
    let stuck_while_connecting = 0u32;
    let wedge_hint_shown = false;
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
        devices.iter().map(|(_, s)| s).map(|s| host.channel_of(s)).collect();
    if cfg!(feature = "fleet") {
        known_channels.extend(ports.identity.fleet_channel());
    }
    let last_devices_scan = Instant::now();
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
    let bind_ours: HashMap<String, Vec<u8>> = HashMap::new();
    let bind_theirs: HashMap<String, Vec<u8>> = HashMap::new();
    // The transport source each pid's nonces were exchanged on. A replacement
    // transport can reuse the same peer id; nonces from the previous transport
    // must not be carried across (see the reset in `ChannelReady`).
    let bind_source: HashMap<String, net::SourceId> = HashMap::new();
    // How many times a transport-source change cleared each pid's nonce maps.
    // Diagnostic only: reported with every fleet-hello verdict (`fhello`).
    let bind_resets: HashMap<String, u32> = HashMap::new();
    // The challenge epoch (installed link generation + source), our outstanding
    // challenge with its bounded retry, and superseded nonces kept verify-only
    // for a short TTL (recv/fleet_bind.rs). `bind_ours` stays the current nonce.
    let bind_epoch: HashMap<String, fleet_bind::Epoch> = HashMap::new();
    let bind_challenge: HashMap<String, fleet_bind::Challenge> = HashMap::new();
    let bind_retired: HashMap<String, fleet_bind::Retired> = HashMap::new();
    let fleet_trace = ports.env.fleet_hello_trace.clone();
    // Links already reported by the unverified watchdog, by (pid, generation).
    let fleet_unverified_said: HashSet<(String, u32)> = HashSet::new();
    let fleet_pending: std::collections::HashSet<String> = Default::default();
    // When we last armed a fleet direct for a peer, so the arm sites (the
    // roster push and the sibling's repeated transport-offer) cannot start an
    // unbounded number of direct attempts and fill the retirement drain.
    let fleet_arm_at: std::collections::HashMap<String, Instant> = Default::default();
    // Arms the cooldown refused while nothing was pending (owed_arm_step).
    let fleet_arm_owed: std::collections::HashMap<String, OwedArm> = Default::default();
    let fleet_verified: std::collections::HashSet<String> = Default::default();
    // Peer-triggered store writes run off the loop, in order (StoreLane).
    let store_lane = StoreLane::start(tx.clone());
    // Receive completions run off the loop too, on their own lane.
    let recv_lane = StoreLane::start(tx.clone());
    // Identity proofs, access changes (cuts, freezes) and rosters, on their
    // own lane, never queued behind the store lane's other writes
    // (StoreReads::priority_lane).
    let priority_lane = StoreLane::start(tx.clone());
    // Store READS the loop decides on (the devices scan, the held events'
    // reads), on a lane of their own: one at a time and applied in order, so
    // no applied read is older than one applied before it, and never queued
    // behind a durable write (a read queued while a write runs sees the store
    // as an inline read then would: without it).
    let read_lane = StoreLane::start(tx.clone());
    // Device keys whose fleet index write is queued or running, so a repeat
    // hello from the same device does not queue a second one.
    #[cfg(feature = "fleet")]
    let fleet_indexing: HashSet<[u8; 32]> = HashSet::new();
    #[cfg(feature = "fleet")]
    let fleet_record_owed: HashMap<[u8; 32], handlers::control_fleet::OwedRecord> = HashMap::new();
    // Device keys whose certificate renewal is queued or running (owner side).
    let cert_renewing: HashSet<[u8; 32]> = HashSet::new();
    // Links whose verified identity-expose is being recorded (StoreLane).
    let exposing: HashSet<String> = HashSet::new();
    let provisional_held: HashSet<String> = HashSet::new();
    // The sender became unreachable (its reconnect ladder ran out) while a
    // completion of its bytes was still running: once the last completion is
    // answered with nothing stored, the receive fails as it would have then.
    let sender_exhausted = false;
    // Offers that arrived while this link's `fleet-hello` was still in flight.
    // Verification is MUTUAL and the two directions are not synchronized: the
    // sender proves US, then offers, and its offer can beat our verification of
    // IT. Deciding then reads `binding=None` on a link that is about to be
    // Proven, and the gate declines a transfer it would have allowed a moment
    // later. Measured as a ~1-in-6 spurious decline between two siblings. The
    // answer is to wait for the identity to settle, not to widen the gate:
    // whether the peer is authorized is exactly what is still being computed.
    let fleet_deferred_offers: Vec<(String, DeferredControl, Instant)> = Vec::new();
    // Fleet auto-mesh: hellos from siblings whose certificate verified but whom
    // the owner's signed roster we hold does not list (yet). Held, not
    // admitted and not dropped: the roster usually arrives first, but when a
    // sibling's hello wins that race the link must not be lost for good. Each
    // accepted roster replays these through the same verification.
    let fleet_unlisted_hellos: std::collections::HashMap<String, DeferredControl> =
        Default::default();
    // Brokered meeting places we have joined: channel -> its one-time secret.
    // Kept so a peer arriving on one is proved by that secret, exactly as a
    // paired peer is proved by a pair secret.
    // The value also carries the device key of the sibling that brokered it,
    // so revoking that key closes the meeting place it opened (revocation_live).
    let brokered: HashMap<String, (String, crate::recv::revocation::BrokeredBy)> =
        HashMap::new();
    // Links dialed on a brokered meeting place, by pid -> who brokered it. Each
    // adoption of such a link (first DirectReady and every repair) is re-bound
    // to the broker's proven identity, never to the name the peer announced.
    let brokered_pids: HashMap<String, crate::recv::revocation::BrokeredBy> = HashMap::new();
    // Forget / revoke, live (revocation_live.rs). `revocation_snap` is the store
    // the last sweep acted on; a different one, or a `revocation-sync` request
    // (`revocation_sweep_now`), runs the sweep on this iteration's scan.
    // `revoked_secrets` collects held secrets the store dropped, wherever they
    // were noticed, until the sweep closes the links that used them.
    let revocation_snap = ports.daemon.revocation_snapshot();
    let revocation_sweep_now = false;
    // Links whose device's invitation ended, already withdrawn (said once).
    let expired_unrouted: std::collections::HashSet<String> = Default::default();
    let revoked_secrets: std::collections::HashSet<String> = Default::default();
    // Meeting places of devices forgotten while this daemon ran. The server keeps
    // us listed on them, so the forgotten device still finds us there; a dial on
    // one is answered `not-recognized` (a refusal it reports at once, exit 4)
    // instead of being buffered until its sender times out.
    let forgotten_channels: std::collections::HashSet<String> = Default::default();
    // Links whose peer claimed a pairing this store does not hold (its
    // pair-proof failed: forgotten here, or never paired). Every shell-class
    // open on such a link is refused as unrecognized before any handler runs,
    // so a forgotten device hears who refused it and why, not "serving is off"
    // or "no grant", which named fixes that cannot apply.
    let unrecognized_pids: std::collections::HashSet<String> = Default::default();
    let revocation_waiters: Vec<Req> = Vec::new();
    let access_sync_waiters: Vec<recv_loop::AccessSyncWaiter> = Vec::new();
    // The devices scan's reads run on the StoreLane (devices_scan.rs): the
    // handle they read through, and the scan in flight (its read number,
    // whether it was a forced sweep, and the revocation-sync waiters it will
    // answer). One at a time, and only its own result ends it; one whose job
    // panicked comes back as `ReadLost` and hands its waiters to the next.
    let revocation_reads = ports.daemon.revocation_reads();
    let scan_in_flight: held_reads::ReadSlot<(bool, Vec<Req>)> = Default::default();
    // The warm-hold tick decides which peers to dial on the paired devices
    // and the warm settings: read on the read lane too, one tick's read at a
    // time, and the tick runs on the pass that applies it.
    let warm_in_flight: held_reads::ReadSlot<()> = Default::default();
    let warm_ready = None;
    // Every read-lane read is numbered (held_reads.rs, ReadSeq), and a result
    // is applied only to what queued it.
    let read_seqs = held_reads::ReadSeqs::default();
    // A scan's answers to its revocation-sync waiters, held until every held
    // event and warm-link request read before that scan is handled.
    let revocation_answers: held_reads::AfterReads<(Req, Value)> = Default::default();
    // Events that dial on a held pair secret wait for a store read made off
    // the loop after they arrived, and are handled against it
    // (held_reads.rs, Conn::store_view).
    let held = held_reads::HeldReads::default();
    // Warm-link control requests (exec, pty, a warm send, a brokered meeting
    // place) resolve the peer's link against the device store
    // (`warm_link_for`). They wait the same way: a store read queued after
    // they arrived, on the read lane, and are served against it (waiting, in
    // flight since, ready).
    let ctl_reads: held_reads::ReadBatch<Req> = Default::default();
    // Reads whose jobs panicked, by kind: the next of that kind waits out a
    // backoff, so a read that always panics never spins the loop.
    let read_losses = held_reads::ReadLosses::default();
    // The read lane's running job, watched: one that does not come back is
    // reported (log, `cap-status`), never replaced.
    let lane_watch = held_reads::LaneWatch::default();
    let priority_watch = held_reads::WriteLaneWatch::default();
    let store_watch = held_reads::WriteLaneWatch::default();
    // How long an offer may wait for its sender to prove itself before we decide
    // anyway. Bounded on purpose: waiting forever for a hello that never comes
    // would turn a clean decline into the 45s timeout it replaced.
    let fleet_offer_grace = ports.env.fleet_offer_grace;
    // Which binding epoch each verdict and each hello we sent belongs to
    // (`fleet_bind::Standing`), so a rotation drops only what an older
    // binding earned and a hello sent on an older binding is sent again.
    let fleet_standing = fleet_bind::Standing::default();

    // Daemon-managed mount state: the daemon holds the sshfs child processes and
    // monitors their health centrally instead of spawning per-mount threads.
    let last_mount_check = Instant::now();

    // WARM-HOLD: periodic check for warm peers that need connections
    let last_warm_hold_tick = Instant::now();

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
    let last_signaling = Instant::now();
    let mut signaling_down_since: Option<Instant> = None;
    let reconnect_attempt: u32 = 0;
    let mut last_reconnect_try = Instant::now();
    let mut reconnect_wait = Duration::ZERO;
    // When the current connection came up (None while down). The ladder only
    // restarts after a connection that stayed up signaling_health::STABLE_AFTER.
    let mut signaling_up_since: Option<Instant> = Some(Instant::now());
    let down_reason = String::new();
    // When the forced `sync` probe went out (None: no probe outstanding).
    let probed_silence: Option<Instant> = None;
    // Repeated reconnect lines are collapsed, not written once per cycle.
    let signaling_log = signaling_health::LogCollapse::default();
    let mut health = signaling_health::Health::default();
    if signaling_self_heal {
        health.note_serving();
        host.report_signaling(&health);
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
        host.report_signaling(&health);
    }
    // The re-dial runs in its own task so a server that drops packets (a
    // connect that takes its whole timeout) never stalls this loop: links,
    // the control socket and local discovery keep being served meanwhile.
    let reconnect_task: Option<tokio::task::JoinHandle<anyhow::Result<filament_signal::Client>>> = None;
    let last_watchdog = Instant::now();
    // Link self-heal cadence (the multi-minute-outage fix, #3). A transport that
    // died past the QUIC idle timeout lingers in `links` as a zombie and SUPPRESSES
    // the KnownPeer re-dial (start_direct early-returns when a link exists), so the
    // overlay never recovers. We DROP dead links here (so the next KnownPeer
    // re-push re-establishes, single-driver + glare-safe = the model's proven
    // disconnect->recover) but do NOT re-dial ourselves - a timer-based re-dial on
    // BOTH ends caused a supersede storm. The L3 route is intentionally KEPT
    // (continuity), so the re-establish's add_peer swaps the transport under the
    // same overlay IP and the session resumes.
    let last_link_health = Instant::now();
    // Periodic liveness observation: refreshes lastSeen for devices with a
    // live link, independent of traffic. Without this an idle-but-connected
    // device would decay against its offline budget and be reaped while alive.
    let last_liveness_observe = Instant::now();
    // Periodic sweep: marks lapsed delegated records (deadline passed, no
    // observation revived them). State-only; the gate already denies past the
    // deadline, the sweep is what makes LAPSED visible in `devices`.
    let last_sweep = Instant::now();
    // The lapsed sweep and the LAN state file run OFF the loop (see their
    // sites below); each keeps at most one job in flight.
    let sweep_job: Option<tokio::task::JoinHandle<usize>> = None;
    let lan_state_job: Option<tokio::task::JoinHandle<()>> = None;
    // Local discovery rounds being planned on the StoreLane: the periodic one
    // (at most one in flight) and one per device a beacon was heard from, by
    // when each was queued. A plan that never came back (its job panicked)
    // stops blocking the next one after LAN_PLAN_STALE.
    let lan_round_planning: Option<Instant> = None;
    let arm_gate_read: Option<Instant> = None;
    let facts_read: Option<Instant> = None;
    let lan_beacon_planning: HashMap<String, Instant> = HashMap::new();
    // Whether the delisted-sibling store problem was already said (once per
    // episode, not every sweep).
    let last_renewal_check = Instant::now();
    let last_route_reconcile = Instant::now();
    let last_link_underlay = Instant::now();
    let last_wg_check = Instant::now();
    // Owner-only roster push: mint + push the mesh roster on membership change,
    // validity refresh, or a newly-established link.
    let last_gossip = Instant::now();
    let gossip_cursor: usize = 0;
    let hello_sent: std::collections::HashMap<String, (u64, u64)> = std::collections::HashMap::new();
    let access_cache = crate::access_store::SharedAccessStore::new();
    let _ = access_cache.refresh_cut_snapshot(
        &host.config_dir(),
        host.device_pubkey_bytes().as_ref(),
        crate::access_store::now_utc_secs(),
    );
    conn.set_access_cache(access_cache.clone());
    let (authkey_channels, mesh_root_channel) = if daemon
        && !host.config_dir().as_os_str().is_empty()
        && crate::access_store::PersistentAccessStore::exists(&host.config_dir())
    {
        access_cache
            .with_store(&host.config_dir(), |ps| {
                let now = crate::access_store::now_utc_secs();
                let sk = host.device_pubkey_bytes();
                let ak: std::collections::BTreeSet<String> =
                    crate::authkey_access::active_authkey_channels(
                        ps.store(),
                        sk.as_ref(),
                        ps.local_state(),
                        now,
                    )
                    .into_iter()
                    .collect();
                let mc = crate::authkey_access::mesh_channel(ps.store());
                Ok((ak, mc))
            })
            .unwrap_or_default()
    } else {
        (std::collections::BTreeSet::new(), None)
    };
    let authkey_admitter =
        std::sync::Arc::new(std::sync::Mutex::new(crate::authkey_access::AdmitterState::default()));
    let ephemeral_last_seen: std::collections::BTreeMap<[u8; 32], u64> =
        std::collections::BTreeMap::new();
    let ephemeral_watch_start = crate::access_store::now_utc_secs();
    let authkey_rate: HashMap<String, (Instant, u32)> = HashMap::new();
    let mesh_backoff: HashMap<String, (Instant, u32)> = HashMap::new();
    let gossip_rate: HashMap<String, (Instant, u32)> = HashMap::new();
    let gossip_owed: HashMap<String, u32> = HashMap::new();
    let gossip_sent_fp: HashMap<String, (u64, tunlion_objects::Hash)> = HashMap::new();
    let gossip_last_fp: HashMap<String, tunlion_objects::Hash> = HashMap::new();
    let safety_probe_rate: HashMap<String, (Instant, u32)> = HashMap::new();
    let denied_history_rate: HashMap<[u8; 32], Instant> = HashMap::new();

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

    // The built-in ssh server on the overlay's port 22: wherever this daemon
    // serves shells by grants (no switch of its own), after the ready edge
    // like any optional work, owned by this invocation.
    #[cfg(feature = "ssh-server")]
    if let (true, Some(m), Some(ssh)) = (l2_enabled && daemon, l3.as_ref(), ports.servers.ssh_host()) {
        crate::ssh_server::set_lend(&shell_user);
        let served = Arc::new(crate::ssh_server::Served { host: host.clone(), cache: access_cache.clone(), ssh, log: log.clone() });
        let tunnel = m.clone();
        let log = log.clone();
        cleanup.tasks.push(tokio::spawn(async move {
            if let Err(why) = crate::ssh_server::serve(tunnel, served).await {
                log.say(&log.paint(Tone::Warn, &format!("  ssh on the overlay is off: {why}")));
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
    let loop_budget = test_hooks::LoopBudget::new(daemon);

    // The store facts the loop reads: what a pass needs of the store, read
    // here once and rebuilt on the store lane (recv/store/loop_facts.rs).
    let loop_facts = crate::recv::store::loop_facts::LoopFacts::new();
    loop_facts.want_files(ports.store.read_snapshot_paths());
    if !host.config_dir().as_os_str().is_empty() {
        loop_facts.serve_decisions(&host.config_dir());
        loop_facts.want_files(crate::owner_authority::AUTHORITY_FILES.iter().map(|f| host.config_dir().join(f)));
    }
    loop_facts.refresh();

    let mut run = RecvLoop {
        log,
        host,
        loop_facts: loop_facts.clone(),
        ports,
        cleanup: LoopCleanup {
            tasks: &mut cleanup.tasks,
            watchdog: &mut cleanup.watchdog,
            signaling: &mut cleanup.signaling,
        },
        conn,
        st,
        sio,
        sess,
        tx,
        rx,
        ctl_rx,
        devices,
        sync_tasks,
        writer_tasks,
        loop_budget,
        l2_enabled,
        l2_muxes,
        pty_bindings,
        parked_opens,
        sender_exhausted,
        run: RunArgs {
            server,
            code,
            dir,
            yes,
            keep_open,
            timeout,
            expect_sha256,
            relay,
            remember,
            daemon,
            output,
            shell_user,
            no_proxy_fallback,
            transport_context,
            report,
            stop,
            to_stdout,
            my_uid,
            quiet_window,
            fleet_offer_grace,
            fleet_trace,
            signaling_self_heal,
            receive_started,
        },
        claim: CodeClaim {
            paired,
            sender_cancelled,
            code_claimed,
            session_parts,
            claim_in_flight,
            claim_held_room,
            code_only,
            recv_code_path,
            recv_pake_template,
            identity_nonces,
            recv_pending_direct,
            recv_identity_hold,
            recv_identity_resent,
            recv_pake_done,
            recv_code_rebuilt_said,
            code_authority_cache,
            recv_pake_budget,
            recv_pake_overall_deadline,
            recv_pake_heard,
            recv_old_peer,
        },
        fleet: FleetLinks {
            bind_ours,
            bind_theirs,
            bind_source,
            bind_resets,
            bind_epoch,
            bind_challenge,
            bind_retired,
            fleet_unverified_said,
            fleet_pending,
            fleet_arm_at,
            fleet_arm_owed,
            fleet_verified,
            #[cfg(feature = "fleet")]
            fleet_indexing,
            #[cfg(feature = "fleet")]
            fleet_record_owed,
            cert_renewing,
            exposing,
            provisional_held,
            fleet_deferred_offers,
            fleet_unlisted_hellos,
            fleet_awaiting_enrol: Default::default(),
            fleet_standing,
            brokered,
            brokered_pids,
            known_channels,
        },
        revoke: Revocation {
            revocation_snap,
            revocation_sweep_now,
            expired_unrouted,
            revoked_secrets,
            forgotten_channels,
            unrecognized_pids,
            revocation_waiters,
            access_sync_waiters,
            revocation_reads,
        },
        reads: StoreReads {
            store_lane,
            recv_lane,
            priority_lane,
            read_lane,
            scan_in_flight,
            warm_in_flight,
            warm_ready,
            read_seqs,
            revocation_answers,
            held,
            ctl_reads,
            ctl_view: None,
            read_losses,
            lane_watch,
            priority_watch,
            store_watch,
            access_cache,
            gossip_rate,
            gossip_owed,
            gossip_sent_fp,
            gossip_last_fp,
            safety_probe_rate,
            denied_history_rate,
            authkey_admitter,
            authkey_channels,
            mesh_root_channel,
            ephemeral_last_seen,
            ephemeral_watch_start,
            ephemeral_watch_tick: None,
            ephemeral_linkless: false,
            ephemeral_attempt_tick: 0,
            authkey_rate,
            mesh_backoff,
        },
        sig: SignalingHeal {
            last_signaling,
            signaling_down_since,
            reconnect_attempt,
            last_reconnect_try,
            reconnect_wait,
            signaling_up_since,
            down_reason,
            probed_silence,
            signaling_log,
            health,
            reconnect_task,
        },
        mesh: MeshState {
            l3,
            #[cfg(feature = "mesh")]
            l3_seen,
            #[cfg(feature = "mesh")]
            l3_verified,
            #[cfg(feature = "mesh")]
            l3_bound: HashMap::new(),
            #[cfg(feature = "mesh")]
            l3_route: Default::default(),
            #[cfg(feature = "mesh")]
            l3_rejudged: HashMap::new(),
            #[cfg(feature = "mesh")]
            l3_claims: Default::default(),
            #[cfg(feature = "mesh")]
            l3_serve: Default::default(),
            #[cfg(feature = "mesh")]
            l3_status,
            #[cfg(feature = "mesh")]
            l3_last_ready,
            l3_status_json,
            #[cfg(feature = "mesh")]
            last_l3_tick,
            #[cfg(feature = "mesh")]
            l3_state_job,
            last_expose_tick,
            wg: crate::wg_exchange::Exchange::default(),
        },
        ticks: Ticks {
            lan_started,
            last_lan_dial,
            last_quiet,
            digest_epoch_fresh,
            digest_alone,
            last_state_ping,
            state_pings,
            owner_ask_push: None,
            owner_ask_frames: None,
            stuck_while_connecting,
            wedge_hint_shown,
            last_devices_scan,
            last_mount_check,
            last_warm_hold_tick,
            last_watchdog,
            last_link_health,
            last_liveness_observe,
            last_sweep,
            sweep_job,
            lan_state_job,
            lan_round_planning,
            arm_gate_read,
            facts_read,
            lan_beacon_planning,
            last_renewal_check,
            last_route_reconcile,
            last_link_underlay,
            last_wg_check,
            last_gossip,
            gossip_cursor,
            hello_sent,
            settle_ticks,
        },
    };
    crate::recv::store::loop_facts::scope(loop_facts, async move {
        loop {
            if let Step::Exit = run.pass().await? {
                return Ok(());
            }
        }
    })
    .await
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

use filament_pair::is_code_shape as regex_lite_code;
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

/// Queue the store read warm-link control requests wait for, when they wait
/// and none is in flight (held_reads.rs, ReadBatch).
fn start_ctl_read(
    ctl: &mut held_reads::ReadBatch<Req>,
    seqs: &mut held_reads::ReadSeqs,
    read_lane: &StoreLane,
    host: &Arc<dyn HostServices>,
    losses: &held_reads::LossLadder,
) {
    // After a lost read the next waits out its backoff (held_reads.rs).
    if !losses.may_start(Instant::now()) {
        return;
    }
    let Some(seq) = ctl.start_read(seqs) else { return };
    let host = host.clone();
    read_lane.read(ReadLost::Ctl(seq), move || StoreDone::CtlRead {
        seq,
        view: crate::conn::StoreView::read(host.as_ref()),
    });
}

/// `fleet-rendezvous` from a one-shot: broker a private meeting place over
/// the sibling's verified daemon link, resolved against the store read the
/// request waited for (`conn.store_view`).
async fn broker_fleet_rendezvous(
    conn: &Conn,
    fleet_verified: &std::collections::HashSet<String>,
    log: &dyn LogSink,
    name: String,
    req: Req,
) {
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
                .filter(|(_, t)| writable(t))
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
}

/// Queue the store read the held events wait for (held_reads.rs), when they
/// wait and none is in flight: a `conn::StoreView` and the prune of the held
/// pairs, as a copy, numbered so it is applied only to them.
fn start_held_read(
    held: &mut held_reads::HeldReads,
    seqs: &mut held_reads::ReadSeqs,
    store_lane: &StoreLane,
    host: &Arc<dyn HostServices>,
    store: &Arc<dyn crate::recv::ports::RecvStore>,
    reads: &Arc<dyn crate::recv::ports::RevocationReads>,
    devices: &[(String, String)],
    losses: &held_reads::LossLadder,
) {
    if !losses.may_start(Instant::now()) {
        return;
    }
    let Some(seq) = held.start_read(seqs) else { return };
    let (identity, files) = (held.inflight_adopts(), held.inflight_offers());
    let (host, reads, mut pruned) = (host.clone(), reads.clone(), devices.to_vec());
    let paths = if files { store.read_snapshot_paths() } else { Vec::new() };
    store_lane.read(ReadLost::Held(seq), move || {
        let mut view = if identity {
            crate::conn::StoreView::read_with_identity(host.as_ref())
        } else {
            crate::conn::StoreView::read(host.as_ref())
        };
        if files {
            view.files = Some(Arc::new(crate::recv::store::ReadSnapshot::read(&paths)));
        }
        let gone = reads.prune_to_store(&mut pruned);
        StoreDone::HeldRead { seq, view, pruned, gone }
    });
}

/// Apply a pruning read off the loop (`RevocationReads::prune_to_store` on a
/// copy of the held pairs) to the pairs the loop holds now: drop every pair
/// whose secret the store dropped, and give each remaining secret the name
/// the store gave it. A pair added since the copy was read (from a later read
/// of the store, the lane being in order) is left as it is. Returns the
/// dropped secrets.
fn devices_scan_prune(
    held: &mut Vec<(String, String)>,
    pruned: &[(String, String)],
    gone: &HashSet<String>,
) -> HashSet<String> {
    let mut removed = HashSet::new();
    held.retain_mut(|(name, secret)| {
        if gone.contains(secret.as_str()) {
            removed.insert(secret.clone());
            return false;
        }
        if let Some((now, _)) = pruned.iter().find(|(_, s)| s == secret) {
            if name != now {
                *name = now.clone();
            }
        }
        true
    });
    removed
}

/// A local discovery plan that has not come back after this long (its lane
/// job panicked) no longer holds up the next one.
const LAN_PLAN_STALE: Duration = Duration::from_secs(60);

/// Plan a local discovery round OFF the loop, for the StoreLane: the paired
/// devices (`host.devices_load`, a read of devices.json), the circular-route
/// guard (each device's recorded overlay addresses, devices.json again, and
/// the overlay's live peers) and each device's remembered addresses (the LAN
/// peer file), with the store snapshot the loop judges existing links
/// against. `beacon` narrows the round to the device a beacon was heard from
/// and dials its beacon address first. The loop only dials the result
/// (`StoreDone::LanDialPlanned`); a pass that did these reads inline held the
/// loop for as long as a loaded disk took.
fn lan_dial_plan(
    host: Arc<dyn HostServices>,
    store: Arc<dyn crate::recv::ports::RecvStore>,
    l3: Option<Arc<dyn MeshTunnel>>,
    lan_store: filament_transport::lan::LanStore,
    beacon: Option<(String, std::net::SocketAddr)>,
    fleet_rv: Option<String>,
) -> impl std::future::Future<Output = crate::lan_glue::DialPlan> + Send + 'static {
    async move {
        let live: Vec<(String, std::net::IpAddr)> = match l3 {
            Some(m) => m.peers_with_transport().await.into_iter().map(|(n, ip, _)| (n, ip)).collect(),
            None => Vec::new(),
        };
        crate::sim_rt::run_blocking(move || {
            let devices = host.secret_holders();
            let stored = crate::recv::store::recorded_overlays(&store.devices_records());
            let own = crate::lan_glue::Ownership::build(stored, live);
            let (only, extra) = match &beacon {
                Some((name, addr)) => (Some(name.as_str()), vec![*addr]),
                None => (None, Vec::new()),
            };
            let revoked_secrets = host.revoked_secrets();
            let remembered: Vec<String> = lan_store.load().into_keys().collect();
            let siblings = store.sibling_dial_targets(host.now_secs());
            let targets = crate::lan_glue::dial_targets(
                &devices,
                &remembered,
                &siblings,
                fleet_rv.as_deref(),
                &|k: &[u8; 32]| host.pairing_revoked(k),
                only,
            )
            .into_iter()
            .map(|(name, secret, fleet)| {
                let addrs = crate::lan_glue::dial_addrs(&lan_store, &name, &extra, &own);
                crate::lan_glue::DialTarget { name, secret, fleet, addrs }
            })
            .collect();
            crate::lan_glue::DialPlan { devices, revoked_secrets, targets }
        })
        .await
        .unwrap_or_default()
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

#[cfg(test)]
#[path = "dispatch/tests/caps_reannounce_tests.rs"]
mod caps_reannounce_tests;

#[cfg(test)]
#[path = "dispatch/tests/proven_hold_tests.rs"]
mod proven_hold_tests;

#[cfg(test)]
#[path = "dispatch/tests/pake_expired_tests.rs"]
mod pake_expired_tests;

#[cfg(test)]
#[path = "dispatch/tests/offer_consent_tests.rs"]
mod offer_consent_tests;

#[cfg(test)]
#[path = "dispatch/tests/resume_own_stream_tests.rs"]
mod resume_own_stream_tests;

#[cfg(test)]
#[path = "dispatch/tests/quiet_exit_tests.rs"]
mod quiet_exit_tests;

#[cfg(test)]
#[path = "dispatch/tests/receive_timeout_tests.rs"]
mod receive_timeout_tests;

#[cfg(test)]
#[path = "dispatch/tests/receive_expected_sha256_tests.rs"]
mod receive_expected_sha256_tests;

#[cfg(test)]
#[path = "dispatch/tests/lifecycle_tests.rs"]
mod lifecycle_tests;

#[cfg(test)]
#[path = "dispatch/tests/peer_step_tests.rs"]
mod peer_step_tests;

#[cfg(test)]
#[path = "dispatch/tests/front_question_tests.rs"]
mod front_question_tests;

#[cfg(test)]
#[path = "dispatch/tests/settle_tests.rs"]
mod settle_tests;

#[cfg(test)]
#[path = "dispatch/tests/expiry_redrive_tests.rs"]
mod expiry_redrive_tests;

#[cfg(test)]
#[path = "dispatch/tests/linked_fleet_offer_tests.rs"]
mod linked_fleet_offer_tests;

#[cfg(test)]
#[path = "dispatch/tests/redial_offer_tests.rs"]
mod redial_offer_tests;

#[cfg(test)]
#[path = "dispatch/tests/inventory.rs"]
mod inventory;

#[cfg(all(test, feature = "mesh"))]
#[path = "dispatch/tests/l3_start_state_tests.rs"]
mod l3_start_state_tests;

#[cfg(test)]
#[path = "dispatch/tests/code_stream_tests.rs"]
mod code_stream_tests;

#[cfg(test)]
#[path = "dispatch/tests/signing_call_sites.rs"]
mod signing_call_sites;

#[cfg(test)]
#[path = "dispatch/tests/fleet_arm_wiring_tests.rs"]
mod fleet_arm_wiring_tests;

#[cfg(test)]
#[path = "dispatch/tests/state_ping_off_loop_tests.rs"]
mod state_ping_off_loop_tests;

#[cfg(all(test, feature = "mesh"))]
#[path = "dispatch/tests/announce_store_check_tests.rs"]
mod announce_store_check_tests;

#[cfg(test)]
#[path = "dispatch/tests/devices_scan_tests.rs"]
mod devices_scan_tests;

#[cfg(test)]
#[path = "dispatch/tests/held_reads_tests.rs"]
mod held_reads_tests;

#[cfg(test)]
#[path = "dispatch/tests/source.rs"]
mod source;

/// First wait before re-adopting an access-channel presence whose membership
/// ended, doubling per repeat up to `MESH_BACKOFF_MAX`.
pub(in crate::recv::dispatch) const MESH_BACKOFF_BASE: Duration = Duration::from_secs(30);
pub(in crate::recv::dispatch) const MESH_BACKOFF_MAX: Duration = Duration::from_secs(30 * 60);

/// The wait after the `level`-th refusal (1-based): base doubled, capped. Pure.
pub(in crate::recv::dispatch) fn mesh_backoff_delay(level: u32) -> Duration {
    let shift = level.saturating_sub(1).min(16);
    MESH_BACKOFF_BASE.saturating_mul(1u32 << shift).min(MESH_BACKOFF_MAX)
}

/// Record that the presence `uid` was refused for lost membership at `now`.
pub(in crate::recv::dispatch) fn note_mesh_backoff(
    map: &mut HashMap<String, (Instant, u32)>,
    uid: &str,
    now: Instant,
) {
    let level = map.get(uid).map_or(0, |(_, l)| *l).saturating_add(1);
    map.insert(uid.to_string(), (now + mesh_backoff_delay(level), level));
}

/// Forget backoff entries that ended long enough ago that the next refusal
/// would start over anyway (bounds the map against rotating uids).
pub(in crate::recv::dispatch) fn prune_mesh_backoff(
    map: &mut HashMap<String, (Instant, u32)>,
    now: Instant,
) {
    map.retain(|_, (until, _)| now < *until + MESH_BACKOFF_MAX);
}

/// The presences on an access channel that hold no link and are not backing
/// off: the ones to dial when the registry learns a new member. Pure.
pub(in crate::recv::dispatch) fn unlinked_member_presences<'a>(
    roster: impl Iterator<Item = &'a serde_json::Value>,
    linked: impl Fn(&str) -> bool,
    on_access_channel: impl Fn(&str) -> bool,
    backing_off: impl Fn(&str) -> bool,
) -> Vec<serde_json::Value> {
    let mut out: Vec<serde_json::Value> = roster
        .filter(|v| {
            let id = v["id"].as_str().unwrap_or_default();
            !id.is_empty()
                && !linked(id)
                && v["channel"].as_str().is_some_and(&on_access_channel)
                && !v["uid"].as_str().is_some_and(&backing_off)
        })
        .cloned()
        .collect();
    out.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    out
}

/// The links whose provisional identity record (`peer-<sid>`) has outlived
/// the link: the record bridges a link's identity proof to what follows on
/// that same link, so it ends with it. Pure; sorted.
pub(in crate::recv::dispatch) fn provisional_records_to_clear(
    held: &HashSet<String>,
    linked: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut out: Vec<String> = held.iter().filter(|p| !linked(p)).cloned().collect();
    out.sort();
    out
}

#[cfg(test)]
mod provisional_record_tests {
    use super::provisional_records_to_clear;
    use std::collections::HashSet;

    #[test]
    fn a_record_ends_with_its_link_and_only_then() {
        let held: HashSet<String> = ["a", "b", "c"].map(String::from).into();
        assert_eq!(provisional_records_to_clear(&held, |p| p == "b"), ["a", "c"]);
        assert!(provisional_records_to_clear(&held, |_| true).is_empty());
    }

    /// The loop is the owner of the record's end: the proof marks the link as
    /// holding one, the central link-end retire clears it. Nothing waits for a
    /// timed sweep or a reset to find it.
    #[test]
    fn the_loop_marks_a_record_at_its_proof_and_clears_it_when_the_link_ends() {
        let store_done = tunlion_source_scan::source!("dispatch/phases/store_done.rs");
        let gates = tunlion_source_scan::source!("dispatch/phases/fleet_gates.rs");
        assert!(store_done.contains("provisional_held.insert("), "the proof must mark the record");
        assert!(gates.contains("provisional_records_to_clear("), "the link end must clear it");
    }
}

/// Dial every member presence that holds no link (see
/// [`unlinked_member_presences`]). The one way a device that the registry
/// vouches for, and that has no pairing record, is linked to: warm-hold's
/// periodic tick and a registry that just learned members both call it.
pub(in crate::recv::dispatch) async fn dial_unlinked_members(
    conn: &mut crate::conn::Conn,
    authkey_channels: &std::collections::BTreeSet<String>,
    mesh_root_channel: &Option<String>,
    mesh_backoff: &HashMap<String, (Instant, u32)>,
    log: &dyn LogSink,
) -> Result<()> {
    let waiting = unlinked_member_presences(
        conn.roster.values(),
        |pid| conn.links.contains_key(pid),
        |ch| authkey_channels.contains(ch) || mesh_root_channel.as_deref() == Some(ch),
        |uid| mesh_backoff_active(mesh_backoff, Some(uid), Instant::now()),
    );
    for p in waiting {
        let pid = p["id"].as_str().unwrap_or_default().to_string();
        // A presence is not the sid making contact: `maybe_adopt` is a Contact
        // and lifts a retirement, and this runs on every warm-hold tick, which
        // restarted a fresh five-rung ladder ten seconds after each
        // exhaustion, forever, toward a sid that never answers. So a member
        // whose ladder gave up waits for the one member-redial decision: the
        // heal bound only when its link had been live, else its retirement
        // window, or a local network change. Contact from the sid itself
        // (`note_sid_contact`) or a new sid still dials at once.
        if !conn.member_redial_due(&pid) {
            log.debug(&format!(
                "member {pid} not dialled: its retry ladder gave up; it is dialled again within the heal bound or on a network change"
            ));
            continue;
        }
        let r = conn.maybe_adopt(&p, true).await;
        peer_step(true, &pid, "member adoption", r, log)?;
    }
    Ok(())
}

/// Whether adopting the presence `uid` from an access channel waits for now.
pub(in crate::recv::dispatch) fn mesh_backoff_active(
    map: &HashMap<String, (Instant, u32)>,
    uid: Option<&str>,
    now: Instant,
) -> bool {
    uid.and_then(|u| map.get(u)).is_some_and(|(until, _)| now < *until)
}


#[cfg(test)]
mod member_presence_tests {
    use super::unlinked_member_presences;
    use serde_json::json;

    /// dovm, 2026-12-19: a member presence whose retry ladder was exhausted
    /// (`STALL-LADDER-EXHAUSTED`, the sid retired) was dialled again by the
    /// warm-hold tick ten seconds later through `dial_unlinked_members`, whose
    /// `maybe_adopt` is a Contact and lifted the retirement it never checked:
    /// a fresh five-rung ladder toward a sid that never answers, forever
    /// (one peer-connection build every ~17 s on the owner daemon). A retired
    /// member stays retired for its window; the presence is not contact.
    #[tokio::test]
    async fn a_member_presence_whose_ladder_gave_up_is_not_dialled_again_in_its_window() {
        let (sio, _far) = filament_signal::Client::loopback().await.expect("loopback client");
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut conn = crate::conn::Conn::for_command(
            filament_transport::TransportContext::default(),
            "http://127.0.0.1:9",
            sio,
            tx,
            "zz-me".to_string(),
            false,
            None,
            false,
            false,
            std::sync::Arc::new(crate::host::NoLog),
            std::sync::Arc::new(crate::host::NoHost),
        );
        let pid = "sid-never-answers";
        conn.roster.insert(pid.into(), json!({"id": pid, "uid": "core-r-1-2", "name": "device", "channel": "mesh"}));
        conn.retire_sid_for_test(pid);
        assert!(conn.sid_retired(pid));
        let access: std::collections::BTreeSet<String> = ["mesh".to_string()].into();
        super::dial_unlinked_members(&mut conn, &access, &None, &Default::default(), &crate::host::NoLog)
            .await
            .expect("dial");
        assert!(conn.sid_retired(pid), "the member dial lifted the retirement of a sid its ladder gave up on");
        assert!(!conn.links.contains_key(pid) && !conn.build_pending(pid), "a retired member was dialled again");
    }

    /// dovm, 2026-12-20: the unnamed device 1bec never answered a link (every
    /// build stayed Connecting), yet `dial_unlinked_members` dialled it again
    /// at the heal bound after each exhausted ladder, forever. The heal bound
    /// is for a member whose link was live before the partition; a sid retired
    /// without a live link keeps its normal retirement window.
    #[tokio::test]
    async fn a_member_whose_link_never_came_up_waits_out_its_retired_window() {
        use crate::conn::MEMBER_HEAL_BOUND;
        let (sio, _far) = filament_signal::Client::loopback().await.expect("loopback client");
        let mut conn = member_conn(sio);
        let pid = "sid-never-linked";
        conn.roster.insert(pid.into(), json!({"id": pid, "uid": "core-r-1-2", "name": "device", "channel": "mesh"}));
        conn.retire_sid_ago_for_test(pid, 0, MEMBER_HEAL_BOUND + std::time::Duration::from_secs(1));
        assert!(conn.sid_retired(pid), "within its 2 minute retirement window");
        let access: std::collections::BTreeSet<String> = ["mesh".to_string()].into();
        super::dial_unlinked_members(&mut conn, &access, &None, &Default::default(), &crate::host::NoLog)
            .await
            .expect("dial");
        assert!(conn.sid_retired(pid), "a member that never answered was dialled at the heal bound");
    }

    fn member_conn(sio: filament_signal::Client) -> crate::conn::Conn {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        crate::conn::Conn::for_command(
            filament_transport::TransportContext::default(),
            "http://127.0.0.1:9",
            sio,
            tx,
            "zz-me".to_string(),
            false,
            None,
            false,
            false,
            std::sync::Arc::new(crate::host::NoLog),
            std::sync::Arc::new(crate::host::NoHost),
        )
    }

    /// The rule book's heal (setup b, owned_join c, owned_join a, partition b,
    /// remove a, heal): a partition that heals elsewhere makes no event on
    /// this device, so a member whose ladder gave up after its link had been
    /// live is found again only by a dial. Retired four times (a 30 minute
    /// window), it is still dialled once the heal-detection bound has passed
    /// since its last retirement: the bound on finding a healed path, whatever
    /// the ladders earned.
    #[tokio::test]
    async fn a_member_retired_longer_than_the_heal_bound_is_dialled_again() {
        let (sio, _far) = filament_signal::Client::loopback().await.expect("loopback client");
        let mut conn = member_conn(sio);
        let pid = "sid-healed";
        conn.roster.insert(pid.into(), json!({"id": pid, "uid": "core-r-1-2", "name": "device", "channel": "mesh"}));
        conn.retire_sid_from_live_ago_for_test(pid, 4, crate::conn::RETIRED_SID_TTL + std::time::Duration::from_secs(1));
        assert!(conn.sid_retired(pid), "within its 30 minute window");
        let access: std::collections::BTreeSet<String> = ["mesh".to_string()].into();
        super::dial_unlinked_members(&mut conn, &access, &None, &Default::default(), &crate::host::NoLog)
            .await
            .expect("dial");
        assert!(!conn.sid_retired(pid), "a member past the heal bound was left retired: a healed path is never found");
    }

    /// A local network change (an interface back, a new address) is the one
    /// local event that a lost path may exist again: a member whose ladder
    /// gave up a moment ago is dialled at once, not after its window.
    #[tokio::test]
    async fn a_local_network_change_dials_a_retired_member_at_once() {
        let (sio, _far) = filament_signal::Client::loopback().await.expect("loopback client");
        let mut conn = member_conn(sio);
        let pid = "sid-path-back";
        conn.roster.insert(pid.into(), json!({"id": pid, "uid": "core-r-1-2", "name": "device", "channel": "mesh"}));
        conn.retire_sid_ago_for_test(pid, 0, std::time::Duration::from_secs(1));
        conn.network_changed_for_test();
        let access: std::collections::BTreeSet<String> = ["mesh".to_string()].into();
        super::dial_unlinked_members(&mut conn, &access, &None, &Default::default(), &crate::host::NoLog)
            .await
            .expect("dial");
        assert!(!conn.sid_retired(pid), "a network change after the retirement did not dial the member");
    }

    /// The member-redial decision, every branch. Pure.
    #[test]
    fn the_member_redial_decision() {
        use crate::conn::{member_redial_due, MEMBER_HEAL_BOUND};
        use std::time::Duration;
        let at = filament_transport::clock::now();
        let s = Duration::from_secs(1);
        assert!(member_redial_due(false, None, false, None, at), "not retired: dialled");
        assert!(!member_redial_due(true, None, false, None, at + MEMBER_HEAL_BOUND), "a digest suppression alone is not redialled here");
        assert!(!member_redial_due(true, Some((at, 0)), true, None, at + s), "within its window");
        assert!(member_redial_due(true, Some((at, 0)), true, None, at + MEMBER_HEAL_BOUND), "a live link's window is capped at the heal bound");
        assert!(member_redial_due(true, Some((at, 4)), true, None, at + MEMBER_HEAL_BOUND), "a long window is capped at the heal bound");
        assert!(!member_redial_due(true, Some((at, 0)), false, None, at + MEMBER_HEAL_BOUND), "a member that never answered is not healed at the bound");
        assert!(member_redial_due(true, Some((at, 0)), false, None, at + crate::conn::RETIRED_SID_TTL), "its normal retirement window dials");
        assert!(member_redial_due(true, Some((at, 4)), true, Some(at + s), at + s + s), "a network change after the retirement");
        assert!(!member_redial_due(true, Some((at + s, 4)), true, Some(at), at + s + s), "a network change before it is not one");
    }

    /// One way to link a member the registry vouches for: the warm tick and a
    /// registry that learned members both call `dial_unlinked_members`, and
    /// neither adopts access-channel presences by its own loop.
    #[test]
    fn the_warm_tick_and_registry_growth_dial_members_through_one_function() {
        for (name, src) in [
            ("phases/upkeep.rs", tunlion_source_scan::source!("dispatch/phases/upkeep.rs")),
            ("phases/store_done.rs", tunlion_source_scan::source!("dispatch/phases/store_done.rs")),
            ("recv_loop.rs", tunlion_source_scan::source!("dispatch/recv_loop.rs")),
        ] {
            assert!(src.contains("dial_unlinked_members("), "{name} must dial members through the one function");
            assert!(!src.contains("unlinked_member_presences("), "{name} must not select members itself");
        }
    }

    #[test]
    fn only_unlinked_access_channel_presences_not_backing_off_are_dialled_when_membership_grows() {
        let roster = vec![
            json!({"id": "b", "uid": "ub", "channel": "mesh"}),
            json!({"id": "a", "uid": "ua", "channel": "mesh"}),
            json!({"id": "linked", "uid": "ul", "channel": "mesh"}),
            json!({"id": "room", "uid": "ur", "channel": "other"}),
            json!({"id": "wait", "uid": "uw", "channel": "mesh"}),
        ];
        let got = unlinked_member_presences(
            roster.iter(),
            |id| id == "linked",
            |ch| ch == "mesh",
            |uid| uid == "uw",
        );
        let ids: Vec<&str> = got.iter().filter_map(|v| v["id"].as_str()).collect();
        assert_eq!(ids, ["a", "b"]);
    }
}

#[cfg(test)]
mod mesh_backoff_tests {
    use super::{mesh_backoff_active, mesh_backoff_delay, note_mesh_backoff, MESH_BACKOFF_MAX};
    use std::collections::HashMap;
    use std::time::Duration;

    #[test]
    fn refused_presences_wait_longer_each_time_up_to_the_cap() {
        assert_eq!(mesh_backoff_delay(1), Duration::from_secs(30));
        assert_eq!(mesh_backoff_delay(2), Duration::from_secs(60));
        assert_eq!(mesh_backoff_delay(3), Duration::from_secs(120));
        assert_eq!(mesh_backoff_delay(40), MESH_BACKOFF_MAX);
        let now = super::Instant::now();
        let mut m = HashMap::new();
        assert!(!mesh_backoff_active(&m, Some("u"), now));
        note_mesh_backoff(&mut m, "u", now);
        assert!(mesh_backoff_active(&m, Some("u"), now + Duration::from_secs(29)));
        assert!(!mesh_backoff_active(&m, Some("u"), now + Duration::from_secs(30)));
        note_mesh_backoff(&mut m, "u", now);
        assert!(mesh_backoff_active(&m, Some("u"), now + Duration::from_secs(59)));
        assert!(!mesh_backoff_active(&m, Some("v"), now));
        assert!(!mesh_backoff_active(&m, None, now));
        // Entries are pruned once they ended a full cap ago.
        super::prune_mesh_backoff(&mut m, now + Duration::from_secs(59));
        assert!(m.contains_key("u"));
        super::prune_mesh_backoff(&mut m, now + Duration::from_secs(60) + MESH_BACKOFF_MAX);
        assert!(m.is_empty());
    }
}
