use crate::link_manager::liveness::carries;
#[cfg(test)]
use super::test_inline;
use super::direct::{BUILD_REAP_GRACE, buffered_offer_signal, held_signal_ttl, is_candidate_sdp_signal};
use super::{
    Conn, DirectAuthDomain, DropReason, Link, LinkEvents, MAX_ATTEMPTS, MAX_LINKS, Presence,
    close_dropped_link,
    ev_weight, ice_fallback_allowed, schedule_retry,
};
use crate::host::Tone;
use crate::sim_rt::{SimHashMap, SimHashSet};
use crate::test_hooks;
use anyhow::Result;
use filament_cap::capability::{BindingStrength, IdentityState, PrincipalKind};
use filament_transport::clock::Instant;
use filament_transport::net::{self, Ev};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;

/// Which existing link an establish may replace. Named values, not a bool, so
/// a call site says what it means.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Replace {
    /// Every caller but one: an existing live link satisfies the request and
    /// is kept (the establish is refused and logged).
    NeverLive,
    /// The retry ladder rebuilding the stuck attempt it was scheduled for.
    StuckAttempt,
    /// The stall ladder's relay escalation. The direct incumbent's data path
    /// is proven wedged, yet its heartbeat still answers, so the verdict gate
    /// keeps it. The relay builds beside it and replaces it at install.
    RelayRescue,
}

impl Replace {
    /// What the install says of the link it replaces. An install is not a
    /// proof: the replacement may not have answered yet, and the link it
    /// replaces may never have been verified (a stuck rung of the ladder).
    pub(super) fn replaced_reason(self) -> &'static str {
        match self {
            Replace::NeverLive => "replaced by a new build",
            Replace::StuckAttempt => "stuck connecting, rebuilt by the retry ladder",
            Replace::RelayRescue => "replaced by the relay rescue",
        }
    }
}

#[cfg(test)]
#[test]
fn an_install_names_why_it_replaced_the_link_and_claims_no_proof() {
    for r in [Replace::NeverLive, Replace::StuckAttempt, Replace::RelayRescue] {
        assert!(!r.replaced_reason().contains("proven"), "{r:?}");
    }
    assert!(Replace::StuckAttempt.replaced_reason().contains("stuck"));
}

/// `ice_config` reuses a config younger than this without asking again.
const ICE_CONFIG_FRESH: Duration = Duration::from_secs(60);
/// Ceiling on the config GET when the cache is not fresh.
const ICE_CONFIG_BUDGET: Duration = Duration::from_secs(3);
/// A failed GET falls back to a cached config younger than this.
const ICE_CONFIG_STALE_OK: Duration = Duration::from_secs(20 * 60);
/// A config that finds direct paths without the API: the owner's STUN list
/// (the `stun` setting, possibly empty), default chunks.
pub(super) fn stun_only_ice_config(context: &filament_transport::TransportContext) -> net::ServerConfig {
    net::stun_only_config(context)
}
/// Ceiling on building a WebRTC peer connection inside an establish.
pub(super) const PEER_BUILD_BUDGET: Duration = Duration::from_secs(5);
/// Off-loop build lifecycle bounds. Four concurrent candidates is enough for a
/// fleet join; more wait in a deduped intent map instead of spawning tasks.
pub(super) const MAX_PENDING_BUILDS: usize = 8;
const MAX_DEFERRED_BUILDS: usize = 64;
pub(super) const MAX_BUILD_EVENTS: usize = 64;
pub(super) const MAX_BUILD_EVENT_BYTES: usize = 256 * 1024;
pub(super) const MAX_BUILD_SIGNALS: usize = 64;
pub(super) const MAX_BUILD_SIGNAL_BYTES: usize = 256 * 1024;

/// One prepared establish that has done only loop-local work: guards, role,
/// generation and the ICE cache decision. No network call has run yet.
#[derive(Clone)]
pub struct BuildPlan {
    pub(super) peer_id: String,
    pub(super) info: Value,
    pub(super) name: String,
    pub(super) uid: Option<String>,
    pub(super) carried_secret: Option<(String, String)>,
    pub(super) generation: u32,
    pub(super) polite: bool,
    pub(super) relay_ice: bool,
    pub(super) config: BuildIce,
    pub(super) replace: Replace,
    pub(super) active_on_apply: bool,
    pub(super) caller: &'static std::panic::Location<'static>,
    pub(super) attempt: u8,
    pub(super) prior_generation: Option<u32>,
    pub(super) signals: std::collections::VecDeque<Value>,
    pub(super) signal_bytes: usize,
}

#[derive(Clone)]
pub(crate) enum BuildIce {
    Cached(net::ServerConfig),
    Fetch,
}

/// The bounded, cancellable build task for one peer. `signals` is the per-pid
/// staging area for inbound signaling that arrives before the candidate is
/// installed. `early` holds candidate-origin events drained from the build's
/// OWN channel; that channel is the immutable provenance, so an event from the
/// previously serving link can never be replayed onto the installed candidate.
pub struct BuildState {
    pub(super) generation: u32,
    pub(super) cancel: Arc<BuildCancel>,
    pub(super) handle: tokio::task::JoinHandle<()>,
    pub(super) started: Instant,
    pub(super) signals: std::collections::VecDeque<Value>,
    pub(super) signal_bytes: usize,
    pub(super) early: std::collections::VecDeque<Ev>,
    pub(super) early_bytes: usize,
    pub(super) events_rx: std::sync::Mutex<mpsc::UnboundedReceiver<Ev>>,
    /// Binding this intent was prepared with (authoritative pair secret). Used
    /// only to decide whether a re-pair supersedes the in-flight intent.
    pub(super) binding: Option<(String, String)>,
    /// A relay rescue built beside a transport-bearing direct incumbent: its
    /// SDP must stage into it even though the peer still has a transport
    /// (see `build_pending`).
    pub(super) beside_incumbent: bool,
}

pub(crate) struct BuildCancel {
    flag: AtomicBool,
    notify: tokio::sync::Notify,
}

impl BuildCancel {
    pub(super) fn new() -> Self {
        Self { flag: AtomicBool::new(false), notify: tokio::sync::Notify::new() }
    }
    pub(super) fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }
    pub(super) fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
    pub(super) async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        self.notify.notified().await;
    }
}

/// A fully built candidate, produced only by the build task. `early` holds the
/// Ev callbacks queued during construction; `events_rx` keeps the same
/// candidate-local channel for later events and is forwarded only after
/// installation.
pub struct BuiltPeer {
    pub(super) peer_id: String,
    pub(super) generation: u32,
    /// Source identity captured from the Peer before any callback was enqueued.
    pub(super) source: net::SourceId,
    pub(super) peer: Arc<net::Peer>,
    pub(super) info: Value,
    pub(super) name: String,
    pub(super) uid: Option<String>,
    pub(super) carried_secret: Option<(String, String)>,
    pub(super) active_on_apply: bool,
    pub(super) replace: Replace,
    pub(super) caller: &'static std::panic::Location<'static>,
    pub(super) prior_generation: Option<u32>,
}

pub(crate) enum BuildStart {
    Started(u32),
    AlreadyBuilding,
    Deferred,
    Busy,
}

/// See `Conn::stuck_episode`.
struct StuckEpisode {
    attempts: u32,
    presence: Presence,
    /// The no-offer count (`no_offer_once`): the rebuild's install drops the
    /// old link, which ends it, but the ladder continues across the rebuild.
    no_offer_once: bool,
    channel_absent: Option<u8>,
    room_absent: Option<u8>,
    digest_deferred: Option<Instant>,
}

/// A build always reports a terminal result, so a failed task releases its
/// per-peer slot instead of blocking retries until the reap grace.
pub enum BuildDone {
    Ready(BuiltPeer),
    Failed { plan: BuildPlan, reason: String },
    Cancelled { plan: BuildPlan },
}


fn close_built(peer: Arc<net::Peer>) {
    peer.mark_closed();
    tokio::spawn(async move { peer.close().await });
}

pub(super) fn discard_built(built: BuiltPeer) {
    close_built(built.peer);
}

fn discard_pending_state(mut state: BuildState) {
    let early = std::mem::take(&mut state.early);
    let queued: Vec<Ev> = {
        let rx = state
            .events_rx
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    };
    for ev in early.into_iter().chain(queued) {
        let inner = match ev {
            Ev::Sourced { inner, .. } => *inner,
            other => other,
        };
        if let Ev::ChannelReady(_, transport) = inner {
            transport.force_close();
        }
    }
}

pub(super) fn discard_state(state: BuildState, peer: Arc<net::Peer>) {
    discard_pending_state(state);
    close_built(peer);
}

fn candidate_transport(ev: &Ev, built: &BuiltPeer) -> Option<Arc<dyn net::Transport>> {
    let Ev::Sourced { source, inner, .. } = ev else { return None };
    let Ev::ChannelReady(pid, transport) = inner.as_ref() else { return None };
    (*source == built.source && pid == &built.peer_id).then(|| transport.clone())
}

pub(super) fn refuse_built_candidate(
    log: Arc<dyn crate::host::LogSink>,
    state: BuildState,
    built: BuiltPeer,
    reason: super::PathRefusal,
) {
    let ready = state.early.iter().find_map(|ev| candidate_transport(ev, &built));
    let mut rx = state.events_rx.into_inner().unwrap_or_else(|p| p.into_inner());
    tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + super::REFUSAL_ACK_BUDGET;
        let ready = tokio::time::timeout_at(deadline, async {
            if ready.is_some() { return ready; }
            while let Some(ev) = rx.recv().await {
                if let Some(t) = candidate_transport(&ev, &built) { return Some(t); }
            }
            None
        }).await.ok().flatten();
        let Some(t) = ready else {
            log.debug(&format!(
                "link-revoked to {} ({}): dropped_no_transport (the candidate never reached ChannelReady)",
                built.peer_id, reason.wire()
            ));
            close_built(built.peer);
            return;
        };
        let nonce = super::refusal_nonce();
        let frame = reason.frame(&nonce);
        let watch = super::AckWatch { pid: built.peer_id.clone(), nonce, signal: None, stream: Some(rx) };
        let notified = super::NotifiedClose {
            pid: built.peer_id,
            t,
            frame,
            watch: Some(watch),
            budget: deadline.saturating_duration_since(tokio::time::Instant::now()),
            closing: Vec::new(),
            peer: Some(built.peer),
        };
        notified.run(log).await;
    });
}

impl Conn {
    pub(super) fn notify_parked_rescue(&mut self, pid: &str) {
        let Some((built, _, notified)) = self.resil.rescue_parked.get_mut(pid) else { return };
        if *notified { return; }
        let Some(state) = self.builds.builds.get(pid) else { return };
        let Some(t) = state.early.iter().find_map(|ev| candidate_transport(ev, built)) else { return };
        *notified = true;
        self.notify_path_refusal(pid, t, super::PathRefusal::RescueParked, false, None);
    }
}

/// Move the build's own queued events into its bounded early buffer. Returns
/// false when a bound was hit; the caller cancels that build. Nothing from the
/// previous link can enter this channel, so everything here is candidate-local.
fn drain_candidate_events(state: &mut BuildState) -> bool {
    loop {
        let ev = {
            let mut rx = state
                .events_rx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            rx.try_recv().ok()
        };
        let Some(ev) = ev else {
            return true;
        };
        let weight = ev_weight(&ev);
        if state.early.len() >= MAX_BUILD_EVENTS
            || state.early_bytes.saturating_add(weight) > MAX_BUILD_EVENT_BYTES
        {
            return false;
        }
        state.early_bytes += weight;
        state.early.push_back(ev);
    }
}


#[allow(clippy::too_many_arguments)]
async fn run_build_task(
    plan: BuildPlan,
    candidate: mpsc::UnboundedSender<Ev>,
    wake: mpsc::UnboundedSender<Ev>,
    wake_pending: Arc<AtomicBool>,
    cancel: Arc<BuildCancel>,
    out: mpsc::UnboundedSender<BuildDone>,
    context: filament_transport::TransportContext,
    server: String,
    sio: filament_signal::Client,
    my_uid: String,
    cache: SharedIceCache,
    relay_forbidden: bool,
) {
    let connect_pid = plan.peer_id.clone();
    let connect_polite = plan.polite;
    let connect_relay = plan.relay_ice;
    let connect_gen = plan.generation;
    // The peer's events wake the loop: the candidate channel is drained only
    // by `pump_builds`, and nothing else turns the loop when a data-channel
    // event lands in it (see `EvSink::waking`).
    let candidate = net::EvSink::waking(candidate, wake.clone(), wake_pending);
    let wake_tx = wake;
    let retry_plan = plan.clone();
    let connect_cfg = plan.config;
    let delay_pid = plan.peer_id.clone();
    let build = async move {
        let mut cfg = match connect_cfg {
            BuildIce::Cached(cfg) => cfg,
            BuildIce::Fetch => match tokio::time::timeout(
                ICE_CONFIG_BUDGET,
                net::fetch_config(&context, &server),
            )
            .await
            {
                Ok(Ok(cfg)) => {
                    lock_ice(&cache).cfg = Some((Instant::now(), cfg.clone()));
                    cfg
                }
                _ if ice_fallback_allowed(connect_relay) => stun_only_ice_config(&context),
                _ => anyhow::bail!("ICE config: no answer within {ICE_CONFIG_BUDGET:?}"),
            },
        };
        if relay_forbidden {
            cfg.ice_servers.retain(|s| net::is_stun_only(s));
        }
        let delay = test_hooks::establish_delay_ms();
        if delay > 0 {
            filament_transport::hooks::debug(&format!(
                "BUILD-DELAY peer={} ms={delay}",
                delay_pid
            ));
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        match tokio::time::timeout(
            PEER_BUILD_BUDGET,
            net::Peer::connect_with_context(
                &context,
                connect_pid,
                my_uid,
                connect_polite,
                cfg.ice_servers,
                connect_relay,
                sio,
                candidate,
                connect_gen,
            ),
        )
        .await
        {
            Ok(Ok(peer)) => Ok(peer),
            Ok(Err(error)) => Err(error),
            Err(_) => anyhow::bail!("building the peer connection took over {PEER_BUILD_BUDGET:?}"),
        }
    };
    tokio::pin!(build);
    let peer = tokio::select! {
        result = &mut build => match result {
            Ok(peer) => peer,
            Err(error) => {
                let _ = out.send(BuildDone::Failed {
                    plan: retry_plan,
                    reason: error.to_string(),
                });
                let _ = wake_tx.send(Ev::BuildWake);
                return;
            }
        },
        _ = cancel.cancelled() => {
            let _ = out.send(BuildDone::Cancelled { plan: retry_plan });
            let _ = wake_tx.send(Ev::BuildWake);
            return;
        }
    };
    let hold = test_hooks::build_hold_ms(&plan.peer_id);
    if hold > 0 {
        filament_transport::hooks::debug(&format!("BUILD-HOLD peer={} ms={hold}", plan.peer_id));
        tokio::time::sleep(Duration::from_millis(hold)).await;
    }
    let source = peer.source();
    let _ = out.send(BuildDone::Ready(BuiltPeer {
        peer_id: plan.peer_id,
        generation: plan.generation,
        source,
        peer,
        info: plan.info,
        name: plan.name,
        uid: plan.uid,
        carried_secret: plan.carried_secret,
        active_on_apply: plan.active_on_apply,
        replace: plan.replace,
        caller: plan.caller,
        prior_generation: plan.prior_generation,
    }));
    let _ = wake_tx.send(Ev::BuildWake);
}

/// One peer's retired build generation. Cancelled generations are terminal:
/// the completion pump will not retry or apply them. Cancellation is per peer,
/// not a global epoch, so retiring A leaves B and C free to build.
#[derive(Clone, Copy)]
pub struct RetiredIntent {
    pub generation: u32,
    pub at: Instant,
}


/// The cached ICE config (see `Conn::ice_config`).
#[derive(Default)]
pub struct IceCache {
    pub cfg: Option<(Instant, net::ServerConfig)>,
    refreshing: bool,
}
pub type SharedIceCache = Arc<std::sync::Mutex<IceCache>>;

/// Poison-tolerant: a panicked refresh task must not wedge every establish.
pub(super) fn lock_ice(cache: &SharedIceCache) -> std::sync::MutexGuard<'_, IceCache> {
    cache.lock().unwrap_or_else(|e| e.into_inner())
}

/// A stuck link whose retry is scheduled (see `Conn::on_stuck`).
pub struct StuckRetry {
    /// Generation of the stuck attempt. The retry fires only if the link still
    /// carries it: a link replaced or recovered meanwhile makes it stale.
    pub generation: u32,
    /// Attempt number the retry will be (already counted against MAX_ATTEMPTS).
    pub attempts: u32,
}

/// Off-loop WebRTC build lifecycle, intent retirement, revocation state, and
/// stuck-retry tracking owned by `Conn`.
pub struct BuildPipeline {
    /// Off-loop WebRTC build lifecycle: one bounded task per peer, a deferred
    /// intent map for the global cap, and the completion channel the drivers
    /// pump each iteration. No driver holds a lock across a build await.
    pub(super) builds: SimHashMap<String, BuildState>,
    pub(super) build_deferred: std::collections::BTreeMap<String, (BuildPlan, Instant)>,
    pub(super) build_tx: mpsc::UnboundedSender<BuildDone>,
    pub(super) build_rx: std::sync::Mutex<mpsc::UnboundedReceiver<BuildDone>>,
    /// Pair bindings and active intent captured by the caller before a build
    /// starts, applied only when the candidate is installed.
    pub(super) pending_bindings: SimHashMap<String, (String, String)>,
    pub(super) pending_active: SimHashSet<String>,
    /// Per-peer intent generations retired by cancel/drop/peer-left/reap. A
    /// Ready or Failed completion at or below the retired generation is dead:
    /// a queued failure cannot retry a peer that already left, and an older
    /// completion cannot remove a newer intent. A fresh intent gets a higher
    /// `next_gen`, so cancelling one peer never blocks another.
    pub(super) cancelled_intents: SimHashMap<String, RetiredIntent>,
    /// The generation of the newest intent prepared for each pid. Any older
    /// spawn/deferred retry/apply is stale, so a re-pair supersedes an older
    /// retry instead of racing it.
    pub(super) current_intent: SimHashMap<String, u32>,
    /// Peers whose current intent was explicitly forgotten/revoked, with the
    /// generation retired. A same-pid rebuild is refused unless it carries a
    /// fresh authorized binding; a new-signaling-session pid is a new peer.
    pub(super) revoked_peers: SimHashMap<String, RetiredIntent>,
    /// Stable device secrets the store has forgotten. A build carrying one is
    /// refused regardless of pid, so a reconnect cannot re-use a stale label;
    /// only an authenticated re-pair/vouch clears that exact secret. Fleet
    /// rendezvous secrets are NOT device identities and never enter this set.
    pub(super) revoked_bindings: SimHashSet<String>,
    /// Set by a candidate sender when it has queued a `BuildWake`, cleared by
    /// `pump_builds` before it drains. One wake is outstanding at a time, so a
    /// busy data channel cannot flood the main queue with wakes.
    pub(super) candidate_wake: Arc<AtomicBool>,
    /// Last good ICE config and when it was fetched, so an establish does not
    /// block the event loop on the config GET (see `ice_config`). Shared with
    /// the off-loop refresh task.
    pub(super) ice_cache: SharedIceCache,
    /// Retry ladder: the stuck attempt per peer sid whose backoff timer is
    /// running. `on_stuck` records it and returns; `Ev::RetryLink` resumes it.
    pub(super) stuck_retry: SimHashMap<String, StuckRetry>,
    /// Sids signaling reported gone (`known-peer-left`, or absent from two
    /// digests) while a link to them was still only an attempt. The retry
    /// ladder ends such a link instead of rebuilding it: no rebuild can reach
    /// a sid that left. Cleared when the sid makes contact or is announced
    /// again.
    pub(super) departed: SimHashSet<String>,
    /// Sids that sent us WebRTC SDP (a description or a candidate) since the
    /// retry ladder's last verdict on them. The ladder reads it to tell an
    /// answering link that heard no offer from one whose negotiation stalled.
    pub(super) sdp_heard: SimHashSet<String>,
    /// Answering links whose previous ladder verdict also found no SDP from
    /// the peer. The no-offer stop needs two such verdicts in a row, so the
    /// offering end's own first rebuild (about 16 s in) can still land.
    pub(super) no_offer_once: SimHashSet<String>,
    /// The ladder rung a sid reached before its verdict handed it to a direct
    /// attempt (its buffered transport-offer). A link built for the sid next
    /// starts at that count, so direct, WebRTC, stuck, direct again is one
    /// ladder bounded by MAX_ATTEMPTS.
    pub(super) detour_attempts: SimHashMap<String, u32>,
}

impl BuildPipeline {
    pub(super) fn new() -> Self {
        let (build_tx, build_rx) = mpsc::unbounded_channel();
        BuildPipeline {
            builds: SimHashMap::default(),
            build_deferred: std::collections::BTreeMap::new(),
            build_tx,
            build_rx: std::sync::Mutex::new(build_rx),
            pending_bindings: SimHashMap::default(),
            pending_active: SimHashSet::default(),
            cancelled_intents: SimHashMap::default(),
            current_intent: SimHashMap::default(),
            revoked_peers: SimHashMap::default(),
            revoked_bindings: SimHashSet::default(),
            candidate_wake: Arc::new(AtomicBool::new(false)),
            ice_cache: SharedIceCache::default(),
            stuck_retry: SimHashMap::default(),
            departed: SimHashSet::default(),
            sdp_heard: SimHashSet::default(),
            no_offer_once: SimHashSet::default(),
            detour_attempts: SimHashMap::default(),
        }
    }
}

impl Conn {
    /// `force_polite: Some(true)` builds a pure responder link (no local offer)
    /// regardless of uid comparison, required when the link exists to ANSWER
    /// an incoming offer (ensure_responder / glare rebuild). The uid-based role
    /// can come out impolite there (especially on the bare `{id}` roster-miss
    /// fallback, which compares sids), making the "responder" offer too: glare.
    #[track_caller]
    pub fn establish_as(
        &mut self,
        info: Value,
        force_polite: Option<bool>,
    ) -> impl std::future::Future<Output = Result<()>> + '_ {
        let caller = std::panic::Location::caller();
        async move {
            self.establish_as_inner(info, force_polite, caller, Replace::NeverLive)
                .await
        }
    }

    /// The stall ladder's relay escalation: build the relay beside a direct
    /// link whose data path is wedged but whose heartbeat the verdict gate
    /// keeps Up. `relay_committed` and that surviving incumbent otherwise
    /// make `prepare_build` return no plan, and the relay never forms.
    #[track_caller]
    pub(super) fn establish_relay_rescue(
        &mut self,
        info: Value,
        force_polite: Option<bool>,
    ) -> impl std::future::Future<Output = Result<()>> + '_ {
        let caller = std::panic::Location::caller();
        async move {
            self.establish_as_inner(info, force_polite, caller, Replace::RelayRescue)
                .await
        }
    }

    /// The retry ladder's rebuild of a STUCK link (`on_retry_due`): the only
    /// establish allowed to replace a link `has_live_transport` still counts as
    /// live. A stuck WebRTC attempt is exactly that shape (its peer is still
    /// New/Connecting, which #246 counts as progress), and replacing it is the
    /// whole point of the ladder. `on_retry_due` has already checked that the
    /// link is the stuck generation and not connected.
    #[track_caller]
    pub(super) fn reestablish_stuck(
        &mut self,
        info: Value,
    ) -> impl std::future::Future<Output = Result<()>> + '_ {
        let caller = std::panic::Location::caller();
        async move {
            self.establish_as_inner(info, None, caller, Replace::StuckAttempt)
                .await
        }
    }

    /// ICE config for an establish without letting the config GET hold the
    /// event loop. `fetch_config` retries 3x with a 10s timeout each, and it
    /// was awaited inline on every establish, so one slow API answer could
    /// freeze the daemon for ~30s.
    ///
    /// A config younger than ICE_CONFIG_FRESH is reused outright. One younger
    /// than ICE_CONFIG_STALE_OK is reused while a background task refreshes it
    /// OFF the loop. Only with nothing usable cached (the first establish, or
    /// after a long idle) does an establish wait, and then for at most
    /// ICE_CONFIG_BUDGET. TURN credentials are expiry-stamped (backend
    /// FIL_TURN_TTL, 1h default), so every reused config is still valid (C5:
    /// fresh credentials, just not a round trip per attempt).
    async fn ice_config(&mut self) -> Result<net::ServerConfig> {
        let cached = lock_ice(&self.builds.ice_cache).cfg.clone();
        if let Some((at, cfg)) = cached {
            if at.elapsed() < ICE_CONFIG_FRESH {
                return Ok(cfg);
            }
            if at.elapsed() < ICE_CONFIG_STALE_OK {
                self.refresh_ice_config_off_loop();
                return Ok(cfg);
            }
        }
        let got = match tokio::time::timeout(ICE_CONFIG_BUDGET, net::fetch_config(&self.transport_context, &self.server)).await {
            Ok(Ok(cfg)) => {
                lock_ice(&self.builds.ice_cache).cfg = Some((Instant::now(), cfg.clone()));
                return Ok(cfg);
            }
            Ok(Err(e)) => Err(e.context("ICE config")),
            Err(_) => Err(anyhow::anyhow!(
                "ICE config: no answer within {ICE_CONFIG_BUDGET:?}"
            )),
        };
        // A slow config API must not fail the whole connection (a `join` whose
        // first establish found the API slow used to exit 1 after 3 s). STUN is
        // enough to find a direct path, so proceed with it and keep asking for
        // the full config (with TURN) off the loop for the next attempt. A forced
        // relay is the exception: without TURN it cannot work, so say why.
        if ice_fallback_allowed(self.relay_only) {
            if let Err(e) = &got {
                self.log.debug(&format!("{e:#}; continuing with STUN only, TURN when the config arrives"));
            }
            self.refresh_ice_config_off_loop();
            return Ok(stun_only_ice_config(&self.transport_context));
        }
        got
    }

    /// Refresh the cached ICE config on a spawned task (at most one in flight).
    pub(super) fn refresh_ice_config_off_loop(&self) {
        {
            let mut cache = lock_ice(&self.builds.ice_cache);
            if cache.refreshing {
                return;
            }
            cache.refreshing = true;
        }
        let cache = self.builds.ice_cache.clone();
        let server = self.server.clone();
        let context = self.transport_context.clone();
        tokio::spawn(async move {
            let got = net::fetch_config(&context, &server).await;
            let mut cache = lock_ice(&cache);
            cache.refreshing = false;
            if let Ok(cfg) = got {
                cache.cfg = Some((Instant::now(), cfg));
            }
        });
    }

    /// Prepare a build without touching the network. Guards and role election
    /// are loop-local; the ICE cache is read synchronously and a cold fetch is
    /// handed to the build task.
    pub(super) fn prepare_build(
        &mut self,
        info: Value,
        force_polite: Option<bool>,
        caller: &'static std::panic::Location<'static>,
        replace: Replace,
    ) -> Result<Option<BuildPlan>> {
        let peer_id = info["id"].as_str().unwrap_or_default().to_string();
        let carried_secret = self
            .builds.pending_bindings
            .get(&peer_id)
            .cloned()
            .or_else(|| self.links.get(&peer_id).and_then(|l| l.expected_secret.clone()));
        // Per-peer intent guard. A forgotten binding refuses every pid that
        // presents it; a forgotten pid refuses a bare rebuild but accepts a
        // fresh authorized binding (a real re-pair). No display name is a key.
        if self.intent_blocked(&peer_id, carried_secret.as_ref()) {
            self.log.debug(&format!(
                "tunlion: ESTABLISH-REFUSED peer={peer_id} caller={caller}: \
                 its intent was revoked and no fresh binding authorized it"
            ));
            return Ok(None);
        }
        // The ladder's rung asked when it was scheduled (`on_stuck`), and
        // runs when the decision said it may. A responder to the peer's offer
        // answers: only `ensure_responder` builds with `force_polite` set to
        // answering (`build_pacing_guard`).
        let role = if force_polite == Some(true) { super::BuildRole::Answer } else { super::BuildRole::Start };
        if replace != Replace::StuckAttempt {
            if let super::Pace::NotBefore(at) = self.may_build(&peer_id, role) {
                self.note_build_paced(&peer_id, "a WebRTC build", at);
                return Ok(None);
            }
        }
        // A first establish yields to a direct attempt: the attempt owns the
        // peer and builds WebRTC itself when it runs out. The retry ladder's
        // rebuild does not: its WebRTC link already exists and the ladder owns
        // it, and a direct attempt pending beside it is a parallel race (a
        // sibling's re-dial re-arms one every few seconds). Declining here left
        // the stuck link in place with its one-shot watchdog spent, so the
        // ladder stopped until the direct budget ran out; where direct never
        // works (a strict NAT or firewall) the link never came up.
        if self.direct_pending.contains_key(&peer_id)
            && (replace != Replace::StuckAttempt || test_hooks::disable_rebuild_beside_direct())
        {
            return Ok(None);
        }
        let rescues_direct = replace == Replace::RelayRescue
            && self.links.get(&peer_id).is_some_and(|l| l.direct);
        if self.resil.relay_committed.contains(&peer_id)
            && self.links.contains_key(&peer_id)
            && !rescues_direct
        {
            return Ok(None);
        }
        if replace == Replace::NeverLive && self.has_live_transport(&peer_id) {
            self.log.debug(&format!(
                "tunlion: ESTABLISH-REFUSED peer={peer_id} caller={caller}: \
                 keeping its live link ({})",
                self.link_kind(&peer_id)
            ));
            // Reuse, do not strand: a live link that has no binding yet cannot
            // claim the target slot, and a refusal is the LAST establish that
            // peer will get. Claim the store-authorized binding onto THIS link
            // and announce the transport it already serves, with that
            // transport's own immutable source, so the ordinary ChannelReady
            // path takes the slot. Nothing is reattributed: the announcement
            // names the serving Arc, never a replaced one.
            self.claim_live_unbound_link(&peer_id, carried_secret);
            return Ok(None);
        }
        if self.builds.builds.contains_key(&peer_id) {
            let supersedes = self
                .builds.builds
                .get(&peer_id)
                .is_some_and(|state| self.authorized_replacement(&state.binding, &carried_secret));
            if !supersedes {
                // Join, do not retire: the candidate already building is the
                // one the peer can answer (it may carry that very offer), and a
                // binding claim is authorization, not a new negotiation.
                // Retiring it here deleted the only channel that could carry
                // the answer while the replacement waited for a readiness the
                // peer never sent -- it still held the link it had answered.
                self.claim_binding_on_pending_build(&peer_id, carried_secret);
                return Ok(None);
            }
            self.retire_build(&peer_id);
        }
        if let Some((plan, _)) = self.builds.build_deferred.get(&peer_id) {
            if !self.authorized_replacement(&plan.carried_secret, &carried_secret) {
                self.claim_binding_on_pending_build(&peer_id, carried_secret);
                return Ok(None);
            }
            self.retire_build(&peer_id);
        }
        let uid = info["uid"].as_str().map(|s| s.to_string());
        let name = info["name"].as_str().unwrap_or("peer").to_string();
        // An offer held during the direct attempt makes this build its
        // responder: the peer already offered, so answering it is the only role
        // that cannot glare (the same reason `ensure_responder` forces polite).
        // Peek here and take the hold only after the role is decided, so a role
        // error leaves it in place for the next build.
        let held_offer = self
            .direct
            .held_signals
            .get(&peer_id)
            .is_some_and(|h| h.has_offer && h.since.elapsed() < held_signal_ttl());
        let polite = match force_polite {
            Some(value) => value,
            None if held_offer => true,
            None => match uid.as_deref() {
                Some(uid) => net::polite_role(&self.my_uid, uid, &self.my_id, &peer_id)?,
                // Without the peer's uid the two ends could take the same
                // role: defer until presence delivers it.
                None => {
                    self.log.debug(&format!(
                        "role election deferred for {peer_id} caller={caller}: no peer UID"
                    ));
                    return Ok(None);
                }
            },
        };
        let (signals, signal_bytes) = match self.take_held(&peer_id) {
            Some(h) => {
                self.log.debug(&format!(
                    "tunlion: HOLD-REPLAY peer={peer_id} caller={caller}: {} held signal(s) staged into its build",
                    h.signals.len()
                ));
                (h.signals, h.bytes)
            }
            None => (std::collections::VecDeque::new(), 0),
        };
        self.next_gen += 1;
        let generation = self.next_gen;
        let relay_ice = self.relay_only || test_hooks::webrtc_relay_only();
        // This is now the only intent allowed to run/install for this pid. A
        // re-pair therefore supersedes an older deferred retry instead of
        // racing it; the older generation remains retired.
        self.builds.current_intent.insert(peer_id.clone(), generation);
        // Bind the cached value, not the guard: a `match lock_ice(...).cfg.clone()`
        // keeps the temporary MutexGuard alive for the whole match, and the
        // stale arm calls refresh_ice_config_off_loop(), which locks the SAME
        // non-reentrant std::Mutex. That self-deadlocked the daemon loop for the
        // watchdog's 20 s window once the cache aged past ICE_CONFIG_FRESH
        // (caught live on the Android emulator during a stuck-link retry).
        let cached = lock_ice(&self.builds.ice_cache).cfg.clone();
        let config = match cached {
            Some((at, cfg)) if at.elapsed() < ICE_CONFIG_FRESH => {
                self.chunk_size = cfg.chunk_size;
                BuildIce::Cached(cfg)
            }
            Some((at, cfg)) if at.elapsed() < ICE_CONFIG_STALE_OK => {
                self.refresh_ice_config_off_loop();
                self.chunk_size = cfg.chunk_size;
                BuildIce::Cached(cfg)
            }
            _ => BuildIce::Fetch,
        };
        let config = match config {
            BuildIce::Cached(mut cfg) => {
                if self.host.relay_forbidden() {
                    cfg.ice_servers.retain(|s| net::is_stun_only(s));
                }
                BuildIce::Cached(cfg)
            }
            other => other,
        };
        let active_on_apply = self.builds.pending_active.contains(&peer_id) || self.is_active(&peer_id);
        let prior_generation = self.links.get(&peer_id).map(|l| l.generation);
        Ok(Some(BuildPlan {
            peer_id,
            info,
            name,
            uid,
            carried_secret,
            generation,
            polite,
            relay_ice,
            config,
            replace,
            active_on_apply,
            caller,
            attempt: 0,
            prior_generation,
            signals,
            signal_bytes,
        }))
    }

    pub(super) async fn establish_as_inner(
        &mut self,
        info: Value,
        force_polite: Option<bool>,
        caller: &'static std::panic::Location<'static>,
        replace: Replace,
    ) -> Result<()> {
        if let Some(standing) = info["id"].as_str().map(|pid| self.peer_standing_of(pid)).filter(|s| s.refuses()) {
            self.log.debug(&format!(
                "tunlion: not establishing a link to {}: {standing}",
                info["id"].as_str().unwrap_or_default()
            ));
            return Ok(());
        }
        let Some(plan) = self.prepare_build(info, force_polite, caller, replace)? else {
            return Ok(());
        };
        #[cfg(test)]
        if test_inline::enabled() {
            return self.establish_inline(plan).await;
        }
        match self.start_build(plan) {
            BuildStart::Busy => anyhow::bail!("too many concurrent link builds; retry"),
            _ => Ok(()),
        }
    }

    /// Test-only synchronous path. It uses the same plan, peer construction and
    /// installer as the build task; only the task boundary is absent.
    #[cfg(test)]
    pub(super) async fn establish_inline(&mut self, mut plan: BuildPlan) -> Result<()> {
        let pid = plan.peer_id.clone();
        // Signals staged into the plan (an offer held during a direct attempt)
        // replay on install exactly as the off-loop build's do.
        let staged = std::mem::take(&mut plan.signals);
        let mut cfg = match plan.config {
            BuildIce::Cached(cfg) => cfg,
            BuildIce::Fetch => match tokio::time::timeout(
                ICE_CONFIG_BUDGET,
                net::fetch_config(&self.transport_context, &self.server),
            )
            .await
            {
                Ok(Ok(cfg)) => cfg,
                _ if ice_fallback_allowed(plan.relay_ice) => stun_only_ice_config(&self.transport_context),
                _ => anyhow::bail!("ICE config: no answer within {ICE_CONFIG_BUDGET:?}"),
            },
        };
        if self.host.relay_forbidden() {
            cfg.ice_servers.retain(|s| net::is_stun_only(s));
        }
        let peer = tokio::time::timeout(
            PEER_BUILD_BUDGET,
            net::Peer::connect_with_context(
                &self.transport_context,
                plan.peer_id.clone(),
                self.my_uid.clone(),
                plan.polite,
                cfg.ice_servers,
                plan.relay_ice,
                self.sio.clone(),
                self.tx.clone(),
                plan.generation,
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("building the peer connection took over {PEER_BUILD_BUDGET:?}"))??;
        let source = peer.source();
        let binding = self
            .builds.pending_bindings
            .remove(&pid)
            .or(plan.carried_secret.clone());
        let pending_active = self.builds.pending_active.remove(&pid);
        self.install_built(
            BuiltPeer {
                peer_id: pid.clone(),
                generation: plan.generation,
                source,
                peer,
                info: plan.info,
                name: plan.name,
                uid: plan.uid,
                carried_secret: plan.carried_secret,
                active_on_apply: plan.active_on_apply,
                replace: plan.replace,
                caller: plan.caller,
                prior_generation: plan.prior_generation,
            },
            std::collections::VecDeque::new(),
            staged,
            binding,
            pending_active,
        );
        Ok(())
    }

    pub(super) fn start_build(&mut self, plan: BuildPlan) -> BuildStart {
        if self.intent_retired(&plan.peer_id, plan.generation)
            || self.builds.current_intent.get(&plan.peer_id) != Some(&plan.generation)
            || self.intent_blocked(&plan.peer_id, plan.carried_secret.as_ref())
        {
            return BuildStart::AlreadyBuilding;
        }
        if self.builds.builds.contains_key(&plan.peer_id) {
            return BuildStart::AlreadyBuilding;
        }
        if self.builds.builds.len() >= MAX_PENDING_BUILDS {
            if self.builds.build_deferred.len() < MAX_DEFERRED_BUILDS
                || self.builds.build_deferred.contains_key(&plan.peer_id)
            {
                self.builds.build_deferred.insert(plan.peer_id.clone(), (plan, Instant::now()));
                return BuildStart::Deferred;
            }
            return BuildStart::Busy;
        }
        let generation = plan.generation;
        self.spawn_build(plan);
        BuildStart::Started(generation)
    }

    pub(super) fn spawn_build(&mut self, mut plan: BuildPlan) {
        let pid = plan.peer_id.clone();
        let generation = plan.generation;
        let signals = std::mem::take(&mut plan.signals);
        let signal_bytes = plan.signal_bytes;
        let binding = plan.carried_secret.clone();
        let beside_incumbent = plan.replace == Replace::RelayRescue;
        let cancel = Arc::new(BuildCancel::new());
        let task_cancel = cancel.clone();
        let out = self.builds.build_tx.clone();
        // Candidate events go to this build's OWN channel, never the main
        // queue. That is the immutable provenance: the previously serving
        // link's events stay on the main queue, and stale callbacks cannot be
        // replayed onto the candidate after installation.
        let (candidate_tx, candidate_rx) = mpsc::unbounded_channel();
        let wake = self.tx.clone();
        let wake_pending = self.builds.candidate_wake.clone();
        let context = self.transport_context.clone();
        let server = self.server.clone();
        let sio = self.sio.clone();
        let my_uid = self.my_uid.clone();
        let cache = self.builds.ice_cache.clone();
        let relay_forbidden = self.host.relay_forbidden();
        let handle = tokio::spawn(async move {
            run_build_task(
                plan,
                candidate_tx,
                wake,
                wake_pending,
                task_cancel,
                out,
                context,
                server,
                sio,
                my_uid,
                cache,
                relay_forbidden,
            )
            .await;
        });
        self.builds.builds.insert(
            pid,
            BuildState {
                beside_incumbent,
                generation,
                cancel,
                handle,
                started: Instant::now(),
                signals,
                signal_bytes,
                early: std::collections::VecDeque::new(),
                early_bytes: 0,
                events_rx: std::sync::Mutex::new(candidate_rx),
                binding,
            },
        );
    }

    /// Poll the build lifecycle: drain candidate-local events into their
    /// bounded buffers, apply finished candidates, start deferred intents while
    /// slots are free, and reap a task that outlived its grace. Every Conn
    /// driver calls this once per loop turn; it never awaits.
    pub fn pump_builds(&mut self) -> usize {
        // Clear BEFORE draining. An event queued after this point sees the
        // flag clear and sends a fresh wake, so it is never left for an
        // unrelated event to collect; one queued before it is drained below.
        self.builds.candidate_wake.store(false, Ordering::SeqCst);
        // Finished candidate gatherings: their pendings can now race.
        let gathered = std::mem::take(
            &mut *self
                .direct
                .direct_gathered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        for done in gathered {
            self.apply_direct_gathered(done);
        }
        // Installed-link event streams are candidate-local. Forward them only
        // while the link still carries the generation that created the stream;
        // a replaced/dropped link's queued events are discarded, never applied
        // to a newer link that reused the pid.
        let linked: Vec<(String, u32)> = self
            .sources.link_events
            .iter()
            .map(|(pid, events)| (pid.clone(), events.generation))
            .collect();
        for (pid, generation) in linked {
            let current = self.links.get(&pid).map(|l| l.generation) == Some(generation)
                || self.draining_path(&pid);
            if !current {
                self.sources.link_events.remove(&pid);
                continue;
            }
            let tx = self.tx.clone();
            if let Some(events) = self.sources.link_events.get_mut(&pid) {
                let mut rx = events
                    .rx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                while let Ok(ev) = rx.try_recv() {
                    let _ = tx.send(ev);
                }
            }
        }
        self.pump_closing();
        // Candidate events are drained here, never taken from the main queue.
        // An event from the previously serving link therefore cannot be
        // replayed onto a candidate that is about to install.
        let mut overflow: Vec<String> = Vec::new();
        for (pid, state) in self.builds.builds.iter_mut() {
            if !drain_candidate_events(state) {
                overflow.push(pid.clone());
            }
        }
        for pid in overflow {
            self.cancel_build(&pid);
        }
        // Retirement entries are bounded by outstanding work plus the build
        // reap grace. A build task is aborted/reaped at that bound, and its
        // completion is drained in the same pump, so no queued completion can
        // outlive this window; pruning therefore cannot revive a stale apply.
        let now = Instant::now();
        let active: HashSet<String> = self
            .builds.builds
            .keys()
            .chain(self.builds.build_deferred.keys())
            .chain(self.links.keys())
            .cloned()
            .collect();
        self.builds.cancelled_intents.retain(|pid, retired| {
            now.duration_since(retired.at) < BUILD_REAP_GRACE || active.contains(pid)
        });
        self.builds.revoked_peers.retain(|pid, retired| {
            now.duration_since(retired.at) < BUILD_REAP_GRACE || active.contains(pid)
        });
        self.builds.current_intent.retain(|pid, _| active.contains(pid));
        let stale_sources: Vec<net::SourceId> = self
            .sources.pending_sources
            .iter()
            .filter(|(_, pending)| now.duration_since(pending.at) >= BUILD_REAP_GRACE)
            .map(|(source, _)| *source)
            .collect();
        for source in stale_sources {
            self.drop_pending_source(source);
        }
        let mut applied = 0usize;
        loop {
            let done = {
                let mut rx = self
                    .builds.build_rx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                rx.try_recv().ok()
            };
            let Some(done) = done else { break; };
            match done {
                BuildDone::Ready(built) => {
                    self.apply_built_peer(built);
                    applied += 1;
                }
                BuildDone::Failed { plan, reason } => {
                    let pid = plan.peer_id.clone();
                    let generation = plan.generation;
                    if self
                        .builds.builds
                        .get(&pid)
                        .is_some_and(|state| state.generation == generation)
                    {
                        self.builds.builds.remove(&pid);
                    }
                    self.log.debug(&format!(
                        "tunlion: BUILD-FAILED peer={pid} attempt={} reason={reason}",
                        plan.attempt
                    ));
                    // A failure queued before peer-left/drop/cancel belongs to
                    // a retired intent. It is terminal: no retry and no link
                    // teardown (the cancel already decided this peer's fate).
                    if self.intent_retired(&pid, generation) {
                        self.log.debug(&format!(
                            "tunlion: BUILD-FAILED peer={pid} gen={generation} retired, not retrying"
                        ));
                        continue;
                    }
                    if plan.attempt + 1 < 3
                        && self.builds.current_intent.get(&pid) == Some(&generation)
                        && !self.builds.builds.contains_key(&pid)
                        && (self.builds.build_deferred.len() < MAX_DEFERRED_BUILDS
                            || self.builds.build_deferred.contains_key(&pid))
                    {
                        let mut retry = plan;
                        retry.attempt += 1;
                        let delay = Duration::from_millis(250u64 << retry.attempt.min(3));
                        let due = Instant::now() + delay;
                        self.builds.build_deferred.insert(pid.clone(), (retry, due));
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let _ = tx.send(Ev::BuildWake);
                        });
                    } else {
                        // Terminal failure: restore the ladder's observable
                        // outcome instead of leaving a silent half-link.
                        self.log.say(&format!(
                            "tunlion: could not build a WebRTC link for {pid}: {reason}"
                        ));
                        // Drop only the generation this failed intent owned. A
                        // newer direct link that landed meanwhile must survive.
                        if self
                            .links
                            .get(&pid)
                            .is_none_or(|l| Some(l.generation) == plan.prior_generation)
                        {
                            self.retire_link(&pid, DropReason::Replaced);
                        }
                    }
                }
                BuildDone::Cancelled { plan } => {
                    let pid = plan.peer_id.clone();
                    let generation = plan.generation;
                    self.log.debug(&format!("tunlion: BUILD-CANCELLED peer={pid}"));
                    // Cancelled is terminal for THIS generation. A newer intent
                    // (higher generation) must keep its slot.
                    let matches = self
                        .builds.builds
                        .get(&pid)
                        .is_some_and(|state| state.generation == generation);
                    if matches {
                        self.builds.builds.remove(&pid);
                    }
                    self.retire_intent(&pid, generation);
                }
            }
        }
        let expired: Vec<String> = self
            .builds.builds
            .iter()
            .filter(|(_, s)| s.started.elapsed() > BUILD_REAP_GRACE)
            .map(|(pid, _)| pid.clone())
            .collect();
        for pid in expired {
            self.cancel_build(&pid);
        }
        while self.builds.builds.len() < MAX_PENDING_BUILDS {
            let now = Instant::now();
            let next = self
                .builds.build_deferred
                .iter()
                .find(|(_, (_, due))| *due <= now)
                .map(|(pid, _)| pid.clone());
            let Some(pid) = next else { break };
            let Some((plan, _)) = self.builds.build_deferred.remove(&pid) else { break };
            if self.builds.builds.contains_key(&pid)
                || self.builds.current_intent.get(&pid) != Some(&plan.generation)
                || self.intent_retired(&pid, plan.generation)
                || self.intent_blocked(&pid, plan.carried_secret.as_ref())
            {
                continue;
            }
            self.spawn_build(plan);
        }
        applied
    }

    pub(super) fn apply_built_peer(&mut self, built: BuiltPeer) {
        let Some(mut state) = self.builds.builds.remove(&built.peer_id) else {
            discard_built(built);
            return;
        };
        if state.generation != built.generation
            || state.cancel.is_cancelled()
            || self.builds.current_intent.get(&built.peer_id) != Some(&built.generation)
            || self.intent_retired(&built.peer_id, built.generation)
        {
            discard_built(built);
            return;
        }
        // A relay rescue displaces the incumbent only on evidence it is
        // broken (`rescue_may_displace`): a merely idle direct link is
        // healthy. Otherwise the candidate waits as a standby: it installs
        // when that evidence appears, and is discarded at the hold bound
        // (`settle_rescue_holds`).
        if built.replace == Replace::RelayRescue && !self.rescue_may_displace(&built.peer_id) {
            {
                self.log.debug(&format!(
                    "tunlion: RESCUE-PARKED peer={}: this end sees the direct link working",
                    built.peer_id
                ));
                let pid = built.peer_id.clone();
                // One rescue build per pid: its state was removed above and no
                // second build can start while it is registered.
                debug_assert!(
                    !self.builds.builds.contains_key(&pid) && !self.resil.rescue_parked.contains_key(&pid),
                    "a second rescue candidate for {pid} while one is parked"
                );
                self.builds.builds.insert(pid.clone(), state);
                if let Some((old, _, _)) = self.resil.rescue_parked.insert(pid.clone(), (built, Instant::now(), false)) {
                    discard_built(old);
                }
                self.notify_parked_rescue(&pid);
                return;
            }
        }
        // A proven, answering incumbent is never replaced by an unproven
        // build: the candidate is discarded instead. (Retiring it is the
        // Down path in heartbeat.rs, once a replacement has answered.)
        // "Answering" means data is moving: a heartbeat-Up incumbent whose
        // data path is frozen (idle past the flowing bound) must not block
        // the candidate. A relay rescue was decided above.
        if built.replace != Replace::RelayRescue
            && self.link_liveness(&built.peer_id).answering()
            && self.link_flowing(&built.peer_id)
        {
            self.log.debug(&format!(
                "tunlion: ESTABLISH-REFUSED peer={} caller={}: the incumbent link is up",
                built.peer_id, built.caller
            ));
            refuse_built_candidate(self.log.clone(), state, built, super::PathRefusal::IncumbentUp);
            return;
        }
        let live = self.has_live_transport(&built.peer_id);
        let newer = self
            .links
            .get(&built.peer_id)
            .is_some_and(|l| Some(l.generation) != built.prior_generation);
        if live
            && (newer
                || (self.link_flowing(&built.peer_id)
                    && built.replace != Replace::StuckAttempt))
        {
            self.log.debug(&format!(
                "tunlion: ESTABLISH-REFUSED peer={} caller={}: a newer link won the race",
                built.peer_id, built.caller
            ));
            discard_state(state, built.peer);
            return;
        }
        if !self.links.contains_key(&built.peer_id) && self.links.len() >= MAX_LINKS {
            self.log.debug(&format!(
                "tunlion: ESTABLISH-REFUSED peer={} caller={}: link cap reached at apply",
                built.peer_id, built.caller
            ));
            discard_state(state, built.peer);
            return;
        }
        debug_assert!(
            built.replace == Replace::StuckAttempt
                || !live
                || !self.link_flowing(&built.peer_id),
            "apply_built_peer must never drop a link with a live, flowing transport"
        );
        let pid = built.peer_id.clone();
        let generation = built.generation;
        let binding = self
            .builds.pending_bindings
            .remove(&built.peer_id)
            .or(built.carried_secret.clone());
        // A revocation that landed after prepare must still fence the apply.
        if self.intent_blocked(&pid, binding.as_ref()) {
            discard_state(state, built.peer);
            return;
        }
        // Anything already emitted during construction is replayed first, in
        // order; then the SAME candidate channel is forwarded for the life of
        // the link. No old-link event can enter it.
        if !drain_candidate_events(&mut state) {
            discard_state(state, built.peer);
            return;
        }
        let early = std::mem::take(&mut state.early);
        let candidate_rx = state
            .events_rx
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pending_active = self.builds.pending_active.remove(&built.peer_id);
        self.install_built(built, early, state.signals, binding, pending_active);
        // The forwarder is owned by the link: pump_builds drains this receiver
        // only while the link still carries `generation`, and drop_link/
        // replacement removes it, discarding queued stale events.
        self.sources.link_events.insert(pid, LinkEvents { generation, rx: std::sync::Mutex::new(candidate_rx), departure_ready: None, departure_pending: None });
    }

    /// The retry-episode state a stuck-attempt rebuild must not lose: the
    /// ladder count (`on_retry_due` stamps it on the old link before the
    /// build lands), the presence it reports, and the departure evidence the
    /// digest reapers have gathered. None when there is no link to carry from.
    pub(super) fn stuck_episode(&self, pid: &str) -> Option<StuckEpisode> {
        let l = self.links.get(pid)?;
        Some(StuckEpisode {
            attempts: l.attempts,
            presence: l.presence,
            no_offer_once: self.builds.no_offer_once.contains(pid),
            channel_absent: self.digest.channel_digest_absent.get(pid).copied(),
            room_absent: self.digest.room_digest_absent.get(pid).copied(),
            digest_deferred: self.digest.digest_deferred.get(pid).copied(),
        })
    }

    pub(super) fn restore_stuck_episode(&mut self, pid: &str, episode: StuckEpisode) {
        if let Some(l) = self.links.get_mut(pid) {
            l.attempts = episode.attempts;
            l.presence = episode.presence;
        }
        if episode.no_offer_once {
            self.builds.no_offer_once.insert(pid.to_string());
        }
        if let Some(n) = episode.channel_absent {
            self.digest.channel_digest_absent.insert(pid.to_string(), n);
        }
        if let Some(n) = episode.room_absent {
            self.digest.room_digest_absent.insert(pid.to_string(), n);
        }
        if let Some(at) = episode.digest_deferred {
            self.digest.digest_deferred.insert(pid.to_string(), at);
        }
    }

    /// At the link cap, a fresh contact may displace a link the retry ladder
    /// is still failing to (re)connect: it has failed at least once, its peer
    /// is not connected and no transport or worker carries bytes. A full table
    /// of such links is exactly what starved enrollment on the owner daemon
    /// (every new device was refused silently while dead sids kept retrying).
    /// Never evicts the active target or a link that is up. Returns true when
    /// a slot was freed.
    pub(super) fn evict_retrying_link(&mut self, for_pid: &str) -> bool {
        let victim = self
            .links
            .iter()
            .filter(|(pid, l)| {
                pid.as_str() != for_pid
                    && !l.direct
                    && l.attempts > 0
                    && l.peer.as_ref().is_some_and(|p| !p.is_connected())
                    && l.transport.as_ref().is_none_or(|t| !carries(t))
                    && self.active.as_deref() != Some(pid.as_str())
            })
            .max_by_key(|(_, l)| l.attempts)
            .map(|(pid, _)| pid.clone());
        let Some(victim) = victim else {
            return false;
        };
        self.log.debug(&format!(
            "tunlion: link cap ({MAX_LINKS}) reached; dropping retrying link {victim} for new contact {for_pid}"
        ));
        // Evicting a failing link gives up on that sid as an exhausted ladder
        // does: neither digest adoption nor warm-hold may restart it (a fresh
        // episode at attempt 0) until the sid itself makes contact. Without
        // this an evicted departed sid was re-dialled by warm-hold seconds
        // later and its ladder never got to exhaust.
        let from_live = self.retiring_link_was_live(&victim);
        self.retire_sid(&victim, from_live);
        self.retire_link(&victim, DropReason::Replaced);
        true
    }

    pub(super) fn install_built(
        &mut self,
        built: BuiltPeer,
        early: std::collections::VecDeque<Ev>,
        signals: std::collections::VecDeque<Value>,
        binding: Option<(String, String)>,
        pending_active: bool,
    ) {
        let webrtc_only = self.direct.webrtc_only.contains(&built.peer_id);
        // A candidate that reached apply with a binding the store still holds
        // is a fresh authorized intent: the old revoked generation stays
        // retired (monotonic generations), but the pid is no longer blocked.
        if let Some((_, secret)) = &binding {
            if self.store_holds_binding(secret) && !self.builds.revoked_bindings.contains(secret) {
                self.builds.revoked_peers.remove(&built.peer_id);
            }
        }
        // Room adoption can select this target after its asynchronous build
        // captured active_on_apply. Keep that current selection across the
        // old-link cleanup, which also clears the active slot.
        let selected_while_building = self.is_active(&built.peer_id);
        // A transport-offer buffered while this candidate was building (no
        // pending and no link existed, so the driver could not arm one) must
        // outlive the old-link cleanup below: `drop_link` clears
        // `buffered_offers`, and nothing else would ever replay it. Take it
        // here, before the cleanup, and requeue it once the link exists.
        //
        // Replay is by rule, not by condition: whatever offer was buffered
        // goes back to the driver's transport-offer arm once this install is
        // in, and that arm's own guards (single dialer, live link, intent)
        // decide. Conditioning the replay on install shape dropped offers a
        // later build then waited on forever (the relay-under-churn stall).
        let staged_offer = self.direct.buffered_offers.remove(&built.peer_id);
        let replay_offer = staged_offer.map(|staged| staged.offer);
        // A stuck-attempt rebuild continues the SAME retry episode against the
        // same sid. `drop_link` below wipes everything keyed by that sid, which
        // made each off-loop rebuild install at attempts 0 with fresh digest
        // clocks: the ladder logged "retrying (2/5)" forever and a departed
        // peer was never retired (prod owner daemon, 12 dead sids re-dialled
        // every ~16 s until the link cap starved enrollment). Carry the episode.
        let carried = (built.replace == Replace::StuckAttempt)
            .then(|| self.stuck_episode(&built.peer_id))
            .flatten();
        // Install is the proven-replacement edge: the old link leaves through
        // the unlink cleanup (accounting, sources, routing) but WITHOUT
        // cancelling any in-flight build. A drop_link here cancelled the
        // peer's other in-flight build (unlink -> cancel_build), which is how
        // a direct install starved a relay build that was still forming.
        let (old, _events) = self.unlink_inner(&built.peer_id, false, built.replace.replaced_reason());
        if let Some(old) = old {
            if built.replace == Replace::RelayRescue && old.direct {
                // Make before break: the relay has not connected yet, and the
                // peer's own ladder may not have cut over. Keep the direct
                // link open until the relay link is Up (`settle_rescue_holds`).
                self.resil.rescue_hold.insert(
                    built.peer_id.clone(),
                    super::stall::RescueHold { link: old, since: Instant::now() },
                );
            } else {
                close_dropped_link(old);
            }
        }
        if webrtc_only {
            self.direct.webrtc_only.insert(built.peer_id.clone());
        }
        let born_principal = if binding.as_ref().is_some_and(|(_, s)| !self.store_holds_binding(s)) {
            PrincipalKind::Delegated { caps: Vec::new() }
        } else {
            PrincipalKind::OwnerDevice
        };
        self.links.insert(
            built.peer_id.clone(),
            Link {
                peer: Some(built.peer),
                info: built.info,
                name: built.name,
                uid: built.uid,
                transport: None,
                generation: built.generation,
                source: built.source,
                attempt: None,
                attempts: 0,
                trusted: false,
                expected_secret: binding,
                lan_binding: None,
                verified_name: None,
                presence: Presence::Connecting,
                direct: false,
                direct_route: "direct-quic".into(),
                established_at: Some(Instant::now()),
                // Same pid, same far-end process: what it said it is stays true.
                peer_daemon: self.links.get(&built.peer_id).is_some_and(|l| l.peer_daemon),
                identity_device_pub: None,
                announced_device_pub: None,
                transport_id: crate::conn::next_transport_id(),
                pair_proof_answered_epoch: None,
                identity_user_pub: None,
                identity_binding: BindingStrength::None,
                identity_state: IdentityState::Pending,
                identity_cert_expires: None,
                identity_proven_fps: None,
                // Born on a secret no pairing holds (the fleet rendezvous
                // secret): no owner-device standing until a verified fleet
                // hello admits it, as the direct path decides.
                principal_kind: born_principal,
                host: self.host.clone(),
            },
        );
        self.note_link_open(&built.peer_id, "built");
        if let Some(episode) = carried {
            self.restore_stuck_episode(&built.peer_id, episode);
        }
        // The ladder handed this sid to a direct attempt that did not hold:
        // the WebRTC link built after it continues that ladder's count.
        if let Some(rung) = self.builds.detour_attempts.remove(&built.peer_id) {
            if let Some(l) = self.links.get_mut(&built.peer_id) {
                l.attempts = l.attempts.max(rung);
            }
        }
        // #892: a WebRTC link for a relay-committed pid has the upgrade
        // prober as its only way back to direct, however it was built: by
        // our own dial, or as the responder to the peer's re-dial (which
        // installs before our dial's relay branch ever runs). Arm it here,
        // held to a running flap cooldown's end.
        if self.resil.relay_committed.contains(&built.peer_id) {
            let until = self.direct_cooldown_for(&built.peer_id, None);
            self.rearm_committed_prober(&built.peer_id, until);
        }
        if built.active_on_apply || pending_active || selected_while_building {
            self.active = Some(built.peer_id.clone());
        }
        self.log.debug(&format!(
            "tunlion: ESTABLISH peer={} caller={} early={} signals={}",
            built.peer_id, built.caller, early.len(), signals.len()
        ));
        for ev in early {
            let _ = self.tx.send(ev);
        }
        for signal in signals {
            let _ = self.tx.send(Ev::Signal(signal));
        }
        // Invariant: an offer buffered before any link or pending existed for
        // a never-live peer is replayed once, when that peer's first link
        // installs. Hand it back to the driver's own transport-offer arm
        // (refusal, re-arm, answer, or buffer again), whose single-dialer and
        // live-link guards still apply. It was removed from the map above, so
        // it replays once, and its envelope names exactly this pid.
        if let Some(offer) = replay_offer {
            self.log.debug(&format!(
                "replaying buffered transport-offer from {} on link install",
                built.peer_id
            ));
            let mut signal = buffered_offer_signal(&built.peer_id, offer);
            // The replay says what the original offer said beyond its
            // candidates (its nonce, whether its port is fixed).
            if let Some(facts) = self.direct.peer_offers.get(&built.peer_id) {
                facts.stamp(&mut signal["data"]);
            }
            let _ = self.tx.send(Ev::Signal(signal));
        }
    }


    pub fn stage_signal(&mut self, data: &Value) -> bool {
        if !is_candidate_sdp_signal(data) {
            return false;
        }
        let Some(pid) = data["from"].as_str() else {
            return false;
        };
        // Every driver hands each signal here first, so this is the one place
        // that sees all of a sid's SDP, staged or not. SDP from a sid is also
        // the sid being there: a departure noted for it is stale.
        self.builds.sdp_heard.insert(pid.to_string());
        self.builds.no_offer_once.remove(pid);
        self.builds.departed.remove(pid);
        if let Some(state) = self.builds.builds.get_mut(pid) {
            if state.signals.len() >= MAX_BUILD_SIGNALS
                || state.signal_bytes + data.to_string().len() > MAX_BUILD_SIGNAL_BYTES
            {
                state.cancel.cancel();
                return true;
            }
            state.signal_bytes += data.to_string().len();
            state.signals.push_back(data.clone());
            return true;
        }
        if let Some((plan, _)) = self.builds.build_deferred.get_mut(pid) {
            if plan.signals.len() >= MAX_BUILD_SIGNALS
                || plan.signal_bytes + data.to_string().len() > MAX_BUILD_SIGNAL_BYTES
            {
                return true;
            }
            plan.signal_bytes += data.to_string().len();
            plan.signals.push_back(data.clone());
            return true;
        }
        false
    }


    /// True when a build for this peer is pending and no transport is installed
    /// yet. A signal that starts the candidate must be staged after this check.
    pub fn build_pending(&self, pid: &str) -> bool {
        (self.builds.builds.contains_key(pid) || self.builds.build_deferred.contains_key(pid))
            && (self.transport_of(pid).is_none()
                || self.builds.builds.get(pid).is_some_and(|b| b.beside_incumbent))
    }


    /// A different binding the store still authorizes is a real re-pair and may
    /// supersede an older in-flight/deferred intent for the same pid. Any other
    /// case is a duplicate establish and is deduped.
    ///
    /// A candidate that has NO binding yet is not stale authority: it is the
    /// candidate the peer may be answering at that moment, and a binding claim
    /// is an authorization fact, not a new negotiation. Retiring it here is the
    /// cross-dial hang: the outbound fallback's claim retired the inbound
    /// responder candidate that carried the peer's offer, and the replacement
    /// then waited for a readiness the peer never sent, because the peer still
    /// held the link it had already answered.
    pub(super) fn authorized_replacement(
        &self,
        current: &Option<(String, String)>,
        incoming: &Option<(String, String)>,
    ) -> bool {
        let Some((name, new)) = incoming else {
            return false;
        };
        if !self.binding_authorized(new) {
            return false;
        }
        match current {
            Some((_, old)) => old != new,
            None => false,
        }
    }

    /// The current device store is the authority for a binding. A hint, a stale
    /// envelope or an arbitrary string is not enough, and a revoked or
    /// forgotten secret never authorizes anything (it stays fail-closed). The
    /// durable record revocation is checked too: `devices_load` deliberately
    /// retains revoked rows with their pair secret until the next sweep.
    pub(super) fn binding_authorized(&self, secret: &str) -> bool {
        !secret.is_empty()
            && !self.builds.revoked_bindings.contains(secret)
            && !self.store_secret_revoked(secret)
            && self.store_holds_binding(secret)
    }

    /// Keep a store-authorized binding claim on the candidate that is already
    /// building instead of minting a rival generation for the same pid.
    ///
    /// `apply_built_peer` reads `pending_bindings` at apply time, so recording
    /// it here is enough for the retained candidate to install bound to the
    /// claimed device. A DIFFERENT claim is never overwritten: that is a re-pair
    /// and takes the supersede path instead.
    pub(super) fn claim_binding_on_pending_build(
        &mut self,
        peer_id: &str,
        carried: Option<(String, String)>,
    ) {
        let Some(binding) = carried.filter(|(_, secret)| self.binding_authorized(secret)) else {
            return;
        };
        if self
            .builds.pending_bindings
            .get(peer_id)
            .is_some_and(|held| held.1 != binding.1)
        {
            return;
        }
        if let Some(state) = self.builds.builds.get_mut(peer_id) {
            if state.binding.is_none() {
                state.binding = Some(binding.clone());
            }
        }
        if let Some((plan, _)) = self.builds.build_deferred.get_mut(peer_id) {
            if plan.carried_secret.is_none() {
                plan.carried_secret = Some(binding.clone());
            }
        }
        self.builds.pending_bindings.insert(peer_id.to_string(), binding);
    }

    /// Bind a LIVE, non-direct link that carries no binding yet to a
    /// store-authorized pair secret, then re-announce the transport it already
    /// serves, tagged with that transport's own immutable source.
    ///
    /// This is the reuse half of the cross-dial fix: refusing an establish must
    /// not leave behind a live-but-unclaimable link. Deliberately narrow -- a
    /// link that already holds a binding is left untouched (so a daemon's
    /// steady roster ticks never re-offer), and a direct link's binding stays
    /// owned by its attempt, never claimed here.
    pub(super) fn claim_live_unbound_link(&mut self, peer_id: &str, carried: Option<(String, String)>) {
        let Some(binding) = carried.filter(|(_, secret)| self.binding_authorized(secret)) else {
            return;
        };
        let Some(link) = self.links.get(peer_id) else {
            return;
        };
        if link.direct || link.lan_binding.is_some() || link.expected_secret.is_some() {
            return;
        }
        let Some(t) = link.transport.as_ref().filter(|t| carries(t)).cloned() else {
            return;
        };
        if let Some(link) = self.links.get_mut(peer_id) {
            link.expected_secret = Some(binding);
        }
        let _ = self.tx.send(Ev::sourced_channel_ready(peer_id.to_string(), t));
    }

    /// True when this build generation is no longer allowed to run or install.
    /// Both tombstones are per peer: a retirement for A says nothing about B.
    pub(super) fn intent_retired(&self, pid: &str, generation: u32) -> bool {
        let cancelled = self
            .builds.cancelled_intents
            .get(pid)
            .is_some_and(|r| generation <= r.generation);
        let revoked = self
            .builds.revoked_peers
            .get(pid)
            .is_some_and(|r| generation <= r.generation);
        cancelled || revoked
    }

    /// Record a generation as terminal. Only the highest retired generation is
    /// kept; `next_gen` is monotonic, so a fresh intent is always above it.
    pub(super) fn retire_intent(&mut self, pid: &str, generation: u32) {
        let entry = self
            .builds.cancelled_intents
            .entry(pid.to_string())
            .or_insert(RetiredIntent { generation, at: Instant::now() });
        if generation > entry.generation {
            entry.generation = generation;
            entry.at = Instant::now();
        }
    }

    /// The current device store is the authority for a re-pair's binding. A
    /// hint, a stale envelope, or an arbitrary new string is not enough.
    pub(super) fn store_holds_binding(&self, secret: &str) -> bool {
        !secret.is_empty() && self.store_devices().iter().any(|(_, held)| held == secret)
    }

    /// Is `pid`'s link the target device `(name, secret)` for ROUTING?
    ///
    /// A pair/proof link answers from its `expected_secret` SECRET alone (the
    /// historical rule; aliases and brokered rendezvous names must keep
    /// working). A LAN link answers only from an exact authenticated DEVICE
    /// reservation whose `(name, secret)` is still a LIVE current-store record
    /// (not revoked) and whose secret is not in the revoked set. Used by send's
    /// active-target selection so a LAN link authenticated with the target's
    /// pair secret is recognized without minting `verified_name`, `trusted`,
    /// Proven, or a worker key. This decides WHICH link carries the request,
    /// never what the peer may do.
    pub fn link_matches_device(&self, pid: &str, name: &str, secret: &str) -> bool {
        let Some(link) = self.links.get(pid) else { return false };
        // Preserve the pre-existing NON-LAN target rule exactly: the link's
        // pair-secret hypothesis matches on the SECRET only, so an alias or a
        // brokered rendezvous name that differs from `expected_secret.0` still
        // selects its link.
        if link
            .expected_secret
            .as_ref()
            .is_some_and(|(_, s)| s.as_str() == secret)
        {
            return true;
        }
        // LAN: only an exact authenticated DEVICE reservation (name AND
        // secret, live current-store record, not revoked) selects the target.
        let Some((_, bound_secret)) = link
            .lan_binding
            .as_ref()
            .and_then(|binding| binding.device.as_ref())
        else {
            return false;
        };
        if bound_secret.as_str() != secret {
            return false;
        }
        let devices = self.store_devices();
        link.authenticated_device_name(
            &devices,
            &self.builds.revoked_bindings,
            &|secret: &str| self.store_secret_revoked(secret),
        )
        .is_some_and(|held| held.eq_ignore_ascii_case(name))
    }

    /// The canonical stored device name of an exact authenticated LAN DEVICE
    /// link, for the daemon's BASELINE transfer consent only.
    ///
    /// The local LAN handshake already verified this device's pair-secret MAC,
    /// so for the transfer capability every paired device holds, a daemon may
    /// accept the offer without asking. This lookup sets nothing; a live LAN
    /// device link is already trusted as the pair from adoption.
    /// A revoked record, or a record that denies transfer, fails closed here
    /// even while its pair secret is still present in the store.
    pub fn authenticated_lan_peer(&self, pid: &str) -> Option<String> {
        let link = self.links.get(pid)?;
        let devices = self.store_devices();
        let name = link
            .authenticated_device_name(
                &devices,
                &self.builds.revoked_bindings,
                &|secret: &str| self.store_secret_revoked(secret),
            )?
            .to_string();
        Some(name)
    }

    /// The device key the peer on `pid` authenticated: the link's own proven
    /// identity, else the key of the record an exact authenticated LAN binding
    /// names. Identity only: what the key may do is the access engine's call.
    pub fn authenticated_device_key(&self, pid: &str) -> Option<[u8; 32]> {
        self.links
            .get(pid)
            .and_then(crate::access_gate::peer_device_key)
            .or_else(|| {
                // The record the authenticated reservation's secret holds.
                self.authenticated_lan_peer(pid)?;
                let secret = self.links.get(pid)?.pair_secret()?;
                self.host.pairing_by_secret(secret).map(|p| p.key())
            })
    }

    /// The name a link-keyed line or reply may name this link
    /// by: a PROVEN `verified_name`, else the canonical current-store name of an
    /// exact authenticated LAN DEVICE binding, else the key name of the device
    /// key the link authenticated (a key-joined device, placed by that name:
    /// `link_manager::eligible`). Display/roster names are NEVER used; a
    /// revoked, unbound or keyless link answers `None`.
    /// The name a sentence about the peer on `pid` gives it, as the owner's
    /// `devices` lists it: its proven name ([`Self::link_peer_name`]), else,
    /// for a device known only by its key (a member through a join key), the
    /// name its own presence said ([`crate::daemon_ctl::said_name`], the
    /// listing's `said`), else its key name. A claim about itself, for
    /// display only (a refusal's `as`): never a name to decide or key by.
    pub fn link_shown_name(&self, pid: &str) -> Option<String> {
        let proven = self.link_peer_name(pid)?;
        if !crate::device_ref::DeviceRef::is_key_name(&proven) {
            return Some(proven);
        }
        let l = self.links.get(pid)?;
        Some(
            crate::daemon_ctl::said_name(l.verified_name.as_deref(), &l.info, &l.name)
                .as_str()
                .filter(|n| !crate::device_ref::DeviceRef::is_key_name(n))
                .map_or(proven, str::to_string),
        )
    }

    pub fn link_peer_name(&self, pid: &str) -> Option<String> {
        self.links
            .get(pid)
            .and_then(|l| l.verified_name.clone())
            .or_else(|| self.authenticated_lan_peer(pid))
            .or_else(|| {
                let l = self.links.get(pid)?;
                crate::access_gate::peer_device_key(l).map(|k| crate::device_ref::DeviceRef::for_key(&k, None).key_name)
            })
    }


    /// Refusal predicate for a build intent.
    ///
    /// A secret the store dropped refuses EVERY pid that presents it. A pid
    /// whose intent was explicitly revoked refuses a bare rebuild, and accepts
    /// only a binding the current store still holds (a real re-pair). Display
    /// names are never keys: several devices may share one.
    pub(super) fn intent_blocked(&self, pid: &str, binding: Option<&(String, String)>) -> bool {
        if let Some((_, secret)) = binding {
            if !secret.is_empty() {
                if self.builds.revoked_bindings.contains(secret) {
                    return true;
                }
                if self.builds.revoked_peers.contains_key(pid) {
                    return !self.store_holds_binding(secret);
                }
                return false;
            }
        }
        self.builds.revoked_peers.contains_key(pid)
    }

    /// Explicit forget/revoke invalidation for the departed set only.
    ///
    /// `revoked_secrets` are DEVICE secrets the store dropped (never a fleet
    /// rendezvous secret). Doomed pids are retired by pid+generation, which is
    /// enough for fleet links whose binding is shared across siblings. A build
    /// is retired only when its own binding is one of the dropped device
    /// secrets; a shared display name is not evidence and never names a target.
    pub fn invalidate_peers(
        &mut self,
        doomed: &[(String, String)],
        revoked_secrets: &HashSet<String>,
    ) {
        for secret in revoked_secrets {
            if !secret.is_empty() {
                self.builds.revoked_bindings.insert(secret.clone());
            }
        }
        // Direct ownership is invalidated by exact attempt, never by pid alone
        // and never by a display name. A revoked DEVICE binding selects only
        // device-domain attempts; fleet and ephemeral attempts are selected only
        // when their own pid is doomed. A newer same-pid device attempt that the
        // current store proves survives its old link's forget.
        let doomed_pids: HashSet<String> =
            doomed.iter().map(|(pid, _)| pid.clone()).collect();
        let mut direct_targets: Vec<(String, net::AttemptId)> = Vec::new();
        let mut push_target = |pid: &str,
                               attempt: net::AttemptId,
                               targets: &mut Vec<(String, net::AttemptId)>| {
            if !targets.iter().any(|(p, a)| p.as_str() == pid && *a == attempt) {
                targets.push((pid.to_string(), attempt));
            }
        };
        for (pid, pending) in &self.direct_pending {
            let revoked_device = pending.auth.domain == DirectAuthDomain::Device
                && pending
                    .auth
                    .device_binding
                    .as_ref()
                    .is_some_and(|(_, secret)| revoked_secrets.contains(secret));
            let doomed_attempt = doomed_pids.contains(pid.as_str())
                && !self.direct_auth_survives_forget(pid, &pending.auth);
            if revoked_device || doomed_attempt {
                push_target(pid, pending.attempt, &mut direct_targets);
            }
        }
        // A standby may already have consumed its pending. Its immutable attempt
        // and authorization snapshot still identify exactly what to retire.
        for (pid, probe) in &self.resil.upgrade_probe {
            let Some(attempt) = probe.token else {
                continue;
            };
            let Some(auth) = probe.auth.as_ref() else {
                continue;
            };
            let revoked_device = auth.domain == DirectAuthDomain::Device
                && auth
                    .device_binding
                    .as_ref()
                    .is_some_and(|(_, secret)| revoked_secrets.contains(secret));
            let doomed_attempt =
                doomed_pids.contains(pid.as_str()) && !self.direct_auth_survives_forget(pid, auth);
            if revoked_device || doomed_attempt {
                push_target(pid, attempt, &mut direct_targets);
            }
        }
        for (pid, promotion) in &self.promote.entries {
            let (Some(attempt), Some(auth)) = (promotion.attempt, promotion.auth.as_ref()) else {
                continue;
            };
            let revoked_device = auth.domain == DirectAuthDomain::Device
                && auth
                    .device_binding
                    .as_ref()
                    .is_some_and(|(_, secret)| revoked_secrets.contains(secret));
            let doomed_attempt =
                doomed_pids.contains(pid.as_str()) && !self.direct_auth_survives_forget(pid, auth);
            if revoked_device || doomed_attempt {
                push_target(pid, attempt, &mut direct_targets);
            }
        }
        for (pid, attempt) in direct_targets {
            self.retire_direct_ownership(&pid, attempt);
        }
        let build_pids: Vec<(String, Option<String>)> = self
            .builds.builds
            .keys()
            .map(|pid| {
                let secret = self
                    .builds.pending_bindings
                    .get(pid)
                    .map(|(_, s)| s.clone())
                    .or_else(|| {
                        self.links
                            .get(pid)
                            .and_then(|l| l.expected_secret.as_ref().map(|(_, s)| s.clone()))
                    });
                (pid.clone(), secret)
            })
            .chain(self.builds.build_deferred.iter().map(|(pid, (plan, _))| {
                (pid.clone(), plan.carried_secret.as_ref().map(|(_, s)| s.clone()))
            }))
            .collect();
        let mut targets: HashMap<String, u32> = HashMap::new();
        {
            let mut add = |pid: &str, generation: u32| {
                let entry = targets.entry(pid.to_string()).or_insert(0);
                *entry = (*entry).max(generation);
            };
            for (pid, _) in doomed {
                // Retire the LINK generation, not a newer authorized build
                // that may already be superseding it for the same pid.
                let generation = self.links.get(pid).map(|l| l.generation).unwrap_or(0);
                add(pid, generation);
            }
            for (pid, secret) in build_pids {
                if secret.as_deref().is_some_and(|s| revoked_secrets.contains(s)) {
                    let generation = self
                        .builds.builds
                        .get(&pid)
                        .map(|state| state.generation)
                        .or_else(|| {
                            self.builds.build_deferred
                                .get(&pid)
                                .map(|(plan, _)| plan.generation)
                        })
                        .unwrap_or(0);
                    add(&pid, generation);
                }
            }
        }
        for (pid, generation) in targets {
            let entry = self
                .builds.revoked_peers
                .entry(pid.clone())
                .or_insert(RetiredIntent { generation, at: Instant::now() });
            if generation > entry.generation {
                entry.generation = generation;
                entry.at = Instant::now();
            }
            // Retire only intents at or below the revoked generation. A newer
            // authorized re-pair for the same pid must keep building.
            self.cancel_intent_through(&pid, generation);
        }
    }

    /// Cancel a build/deferred intent only when it belongs to the retired
    /// generation or older. A newer authorized intent survives.
    pub(super) fn cancel_intent_through(&mut self, pid: &str, generation: u32) {
        let mut removed = false;
        if self
            .builds.builds
            .get(pid)
            .is_some_and(|state| state.generation <= generation)
        {
            if let Some(state) = self.builds.builds.remove(pid) {
                state.cancel.cancel();
                state.handle.abort();
                self.retire_intent(pid, state.generation);
                discard_pending_state(state);
                removed = true;
            }
        }
        if self
            .builds.build_deferred
            .get(pid)
            .is_some_and(|(plan, _)| plan.generation <= generation)
        {
            if let Some((plan, _)) = self.builds.build_deferred.remove(pid) {
                self.retire_intent(pid, plan.generation);
                removed = true;
            }
        }
        if removed {
            self.builds.pending_bindings.remove(pid);
            self.builds.pending_active.remove(pid);
        }
    }

    /// An authenticated vouch authorizes exactly this introduced secret again.
    /// Callers must already have passed trusted + same-owner + not-introduced
    /// and the store write. A different forgotten secret stays revoked.
    pub fn authorize_binding(&mut self, secret: &str) {
        if !secret.is_empty() {
            self.builds.revoked_bindings.remove(secret);
        }
    }

    pub fn note_binding(&mut self, pid: &str, binding: (String, String)) {
        self.builds.pending_bindings.insert(pid.to_string(), binding);
    }

    pub fn note_active(&mut self, pid: &str) {
        self.builds.pending_active.insert(pid.to_string());
    }

    pub fn cancel_build(&mut self, pid: &str) {
        self.retire_build(pid);
        self.builds.pending_bindings.remove(pid);
        self.builds.pending_active.remove(pid);
    }

    /// Retire an in-flight/deferred intent without discarding the caller's
    /// just-recorded binding. Used when a re-pair supersedes an older intent.
    pub(super) fn retire_build(&mut self, pid: &str) {
        if let Some(state) = self.builds.builds.remove(pid) {
            state.cancel.cancel();
            state.handle.abort();
            self.retire_intent(pid, state.generation);
            discard_pending_state(state);
        }
        if let Some((plan, _)) = self.builds.build_deferred.remove(pid) {
            // Deferred-only peers still need a tombstone: a queued Failed for
            // that generation must not re-queue a retry after this cancel.
            self.retire_intent(pid, plan.generation);
        }
    }

    pub fn cancel_builds(&mut self) {
        let pids: Vec<String> = self.builds.builds.keys().cloned().collect();
        for pid in pids {
            self.cancel_build(&pid);
        }
        self.builds.build_deferred.clear();
    }


    /// C3/C4: watchdog or grace expiry, retry that LINK with fresh config,
    /// up to MAX_ATTEMPTS, then drop it. Returns true when the exhausted link
    /// was the active transfer target (send decides whether that is fatal).
    pub async fn on_stuck(&mut self, pid: &str, generation: u32, why: &str) -> Result<bool> {
        // C21: don't burn retry attempts against a peer that told us it's
        // away, re-dialing a suspended tab is wasted attrition.
        if self.is_away(pid) {
            return Ok(false);
        }
        let Some(l) = self.links.get(pid) else {
            return Ok(false);
        };
        // rung-1: a direct link has no WebRTC watchdog (no Peer::connect timer),
        // so on_stuck can't fire for it; defensively no-op if it ever does.
        if l.direct {
            return Ok(false);
        }
        if l.generation != generation || l.peer.as_ref().map(|p| p.is_connected()).unwrap_or(true) {
            return Ok(false); // stale timer from a superseded attempt
        }
        // Stuck and GraceExpired can both fire for one attempt; a retry already
        // scheduled for it owns the ladder step, so a second one must not
        // count another attempt or arm a second timer.
        if self
            .builds.stuck_retry
            .get(pid)
            .is_some_and(|r| r.generation == generation)
        {
            return Ok(false);
        }
        // Gate-18 Mode B: the transfer is COMPLETE (recv_done; recomputed per
        // tick by the recv loop, so this can only be true with by_sid empty and
        // !keep_open) and this link just went stuck/lost. Reconnecting would
        // fetch nothing and merely FLAP the link, resetting attempts and
        // re-arming expected_secret each cycle, so conn.links never empties and
        // the quiet-exit can't fire (RC=124 hang under contention). DROP it
        // instead: links empties, quiet-exit fires. Fenced to complete-only, so
        // a mid-transfer link (recv_done=false) reconnects normally (gate 2/11c).
        // TUNLION_TEST_DISABLE_MODEB_DROP reverts to the old reconnect-always
        // behaviour so the gate proves A/B with ONE binary: baseline (toggle set)
        // hangs to RC=124 under the churn hook; fix (toggle unset) exits cleanly.
        if self.recv_done && !test_hooks::disable_modeb_drop() {
            let was_active = self.is_active(pid);
            self.log.debug(&self.log.paint(
                Tone::Dim,
                &format!(
                    "dropping peer (connection {why} after completion, nothing left to fetch)"
                ),
            ));
            self.retire_link(pid, DropReason::VerdictDown);
            return Ok(was_active);
        }
        // The sid left signaling while this attempt was stuck. A rebuild
        // cannot reach it, so end the ladder here instead of spending its
        // remaining rungs on a peer that is gone.
        if self.builds.departed.contains(pid) && !test_hooks::disable_departed_stop() {
            let was_active = self.is_active(pid);
            self.log.debug(&format!(
                "tunlion: STALL-LADDER-DEPARTED peer={pid} attempts={} reason={why}: \
                 it left signaling, not rebuilding",
                l.attempts + 1
            ));
            self.end_stuck_ladder(pid, false, "left");
            return Ok(was_active);
        }
        // An answering (polite) link makes no offer of its own: it can only
        // connect once the peer offers. A verdict with no SDP from the peer
        // since the previous one (for the first rung: ever) means the rebuild
        // would be another responder waiting for the same missing offer.
        //   - The peer dialled direct instead (a buffered transport-offer):
        //     answer that dial with a direct attempt, as a rung of this ladder.
        //   - Otherwise rebuild once, since the offering end's own first
        //     rebuild may still offer; a second verdict in a row with no SDP
        //     ends the ladder.
        let answering = l.peer.as_ref().is_some_and(|p| p.polite);
        let heard = self.builds.sdp_heard.contains(pid);
        if answering && !heard && !test_hooks::disable_no_offer_stop() {
            let was_active = self.is_active(pid);
            let rung = l.attempts + 1;
            let binding = l.expected_secret.clone().filter(|_| {
                rung < MAX_ATTEMPTS
                    && !self.resil.relay_committed.contains(pid)
                    && self.direct.buffered_offers.contains_key(pid)
            });
            if let Some(binding) = binding {
                // `retire_link` discards the buffered offer and the target
                // slot: carry both across. The offer goes back exactly as it
                // was staged (its link and intent tags guard every later
                // replay), and the slot is pending for whichever link this
                // dial yields. The retire goes through the manager gate: this
                // rung only runs on a stuck (never-Up) answering link, so the
                // gate admits it; against a verdict-Up link it is refused and
                // the direct dial below then builds alongside as a candidate
                // (the in-flight build is never cancelled by the ladder).
                let staged = self.direct.buffered_offers.remove(pid);
                self.retire_link(pid, DropReason::StuckLadder);
                if was_active {
                    self.note_active(pid);
                }
                if let Some(staged) = staged {
                    self.direct.buffered_offers.insert(pid.to_string(), staged);
                }
                self.builds.detour_attempts.insert(pid.to_string(), rung);
                self.redial_direct(pid, &binding).await;
                if self.direct_pending.contains_key(pid) {
                    self.log.debug(&format!(
                        "tunlion: STALL-NO-OFFER peer={pid} attempts={rung} reason={why}: \
                         no WebRTC offer from it; answering its direct transport-offer"
                    ));
                    return Ok(false);
                }
                if self.links.contains_key(pid) {
                    // The dial went the WebRTC way after all (a cooldown):
                    // that link is the ladder's next rung, not a stop.
                    self.log.debug(&format!(
                        "tunlion: STALL-NO-OFFER peer={pid} attempts={rung} reason={why}: \
                         its direct dial built a WebRTC link instead; keeping it"
                    ));
                    return Ok(false);
                }
                // Nothing armed and nothing built: the offer has no taker.
                self.direct.buffered_offers.remove(pid);
                self.builds.pending_active.remove(pid);
                self.log.debug(&format!(
                    "tunlion: STALL-NO-OFFER peer={pid} attempts={rung} reason={why}: \
                     no offer to answer and no direct attempt for its dial, not rebuilding"
                ));
                self.end_stuck_ladder(pid, false, "no-offer");
                return Ok(was_active);
            }
            if !self.builds.no_offer_once.insert(pid.to_string()) {
                self.log.debug(&format!(
                    "tunlion: STALL-NO-OFFER peer={pid} attempts={rung} reason={why}: \
                     the answering end heard no offer from it in two verdicts, not rebuilding"
                ));
                self.end_stuck_ladder(pid, false, "no-offer");
                return Ok(was_active);
            }
        }
        let attempts = l.attempts + 1;
        if attempts >= MAX_ATTEMPTS {
            let was_active = self.is_active(pid);
            self.log.debug(&format!(
                "tunlion: STALL-LADDER-EXHAUSTED peer={pid} attempts={attempts} reason={why}"
            ));
            self.log.debug(&self.log.paint(
                Tone::Dim,
                &format!("dropping peer (connection {why} after {attempts} attempts)"),
            ));
            self.end_stuck_ladder(pid, true, "gave-up");
            return Ok(was_active);
        }
        // DEBUG, resilience internal (link retry).
        self.log.debug(&format!(
            "connection {why}, retrying ({}/{})",
            attempts + 1,
            MAX_ATTEMPTS
        ));
        // Exponential backoff between retries so the attempts are not burned
        // instantly. SCHEDULED, never slept: this runs on the event loop, and
        // sleeping here froze every control request, peer exec and signaling
        // event for the whole ladder (measured: ctl latency up to 4008ms against
        // 7-10ms normal, the loop frozen ~30% of the time with 2-3 ladders).
        // The attempt that went stuck ended unproven: the next rung starts
        // when the one pacing decision allows (`Conn::may_build`).
        self.note_build_unproven(pid, generation);
        let backoff = match self.may_build(pid, super::BuildRole::Start) {
            super::Pace::Now => Duration::ZERO,
            super::Pace::NotBefore(at) => at.saturating_duration_since(Instant::now()),
        };
        // The next rung has to earn its rebuild with fresh SDP from the peer.
        self.builds.sdp_heard.remove(pid);
        if attempts == 1 {
            self.log.debug(&format!("tunlion: ladder started sid={pid}"));
        }
        self.builds.stuck_retry.insert(
            pid.to_string(),
            StuckRetry {
                generation,
                attempts,
            },
        );
        schedule_retry(&self.tx, pid, generation, backoff);
        Ok(false)
    }

    /// End a stuck link's ladder for good: the sid is retired (signaling
    /// re-announcements do not restart it, #892) and the link is dropped.
    /// `escalate` doubles the retirement window as #892 does for a ladder
    /// that ran out; a stop for a departure or a missing offer says nothing
    /// about the path, so it keeps the sid's current level.
    fn end_stuck_ladder(&mut self, pid: &str, escalate: bool, reason: &str) {
        self.log.debug(&format!("tunlion: ladder ended sid={pid} reason={reason}"));
        // A link the manager holds Up is not stuck, whatever an attempt
        // around it did: never retire or drop it for a ladder's sake.
        // (Answering, not merely usable: a stuck ladder IS the repair of a link
        // that stopped answering.)
        if self.link_liveness(pid).answering() {
            self.log.debug(&format!(
                "stuck ladder for {pid} not ended: the link is up"
            ));
            return;
        }
        let from_live = self.retiring_link_was_live(pid);
        if escalate {
            self.retire_sid(pid, from_live);
        } else {
            self.retire_sid_holding_level(pid, from_live);
        }
        self.retire_link(pid, DropReason::StuckLadder);
        self.builds.departed.remove(pid);
        self.builds.sdp_heard.remove(pid);
        self.builds.no_offer_once.remove(pid);
        self.builds.detour_attempts.remove(pid);
    }

    /// Is another sid of `pid`'s device (the same uid) up now? Then `pid`
    /// is the device's earlier process, and nothing will answer on it.
    fn restarted_as_another_sid(&self, pid: &str) -> bool {
        let Some(uid) = self.links.get(pid).and_then(|l| l.uid.as_deref()) else {
            return false;
        };
        self.links.iter().any(|(sid, other)| {
            sid != pid
                && other.uid.as_deref() == Some(uid)
                && self.link_liveness(sid).usable_for_continuity()
        })
    }

    /// `Ev::RetryLink`: the backoff `on_stuck` scheduled has elapsed. Re-check
    /// that the stuck attempt is still the link's CURRENT one (nothing
    /// replaced, dropped or recovered it meanwhile), then rebuild it. Returns
    /// what `on_stuck` returns: true when the ladder is exhausted and the
    /// dropped link was the active transfer target.
    ///
    /// A rebuild failure is not propagated (it used to escape through `?` and
    /// end the caller's loop): it counts as another stuck attempt instead, so
    /// the ladder stays bounded by MAX_ATTEMPTS either way.
    pub async fn on_retry_due(&mut self, pid: &str, generation: u32) -> Result<bool> {
        let Some(pending) = self.builds.stuck_retry.get(pid) else {
            return Ok(false);
        };
        if pending.generation != generation {
            return Ok(false); // a later on_stuck superseded this timer
        }
        let attempts = pending.attempts;
        self.builds.stuck_retry.remove(pid);
        let Some(l) = self.links.get(pid) else {
            self.log.debug(&format!("tunlion: ladder ended sid={pid} reason=dropped"));
            return Ok(false); // dropped meanwhile (peer-left, reap): nothing to retry
        };
        if l.generation != generation {
            self.log.debug(&format!("tunlion: ladder ended sid={pid} reason=replaced"));
            return Ok(false); // replaced meanwhile (direct adopt, supersede)
        }
        if l.peer.as_ref().map(|p| p.is_connected()).unwrap_or(true) {
            self.log.debug(&format!("tunlion: ladder ended sid={pid} reason=recovered"));
            return Ok(false); // recovered on its own during the backoff
        }
        // It left signaling during the backoff: nothing to rebuild toward.
        if self.builds.departed.contains(pid) && !test_hooks::disable_departed_stop() {
            let was_active = self.is_active(pid);
            self.log.debug(&format!(
                "tunlion: STALL-LADDER-DEPARTED peer={pid} attempts={attempts}: \
                 it left signaling during the backoff, not rebuilding"
            ));
            self.end_stuck_ladder(pid, false, "left");
            return Ok(was_active);
        }
        // The device restarted: a newer sid of it is up, so this sid's process
        // is gone and a rung toward it only gathers ICE candidates (sockets)
        // for nothing. Supersession by the device ends the ladder, where a
        // departure notice (above) may come much later.
        if self.restarted_as_another_sid(pid) {
            let was_active = self.is_active(pid);
            self.log.debug(&format!(
                "tunlion: STALL-LADDER-SUPERSEDED peer={pid} attempts={attempts}: \
                 a newer sid of the same device is up, not rebuilding"
            ));
            self.end_stuck_ladder(pid, false, "superseded");
            return Ok(was_active);
        }
        let info = l.info.clone();
        let secret = l.expected_secret.clone();
        // C26: a link that was ever up is *re*connecting; one that never
        // connected is still just connecting, keeps "recovered" honest.
        let prev = match l.presence {
            Presence::Connecting => Presence::Connecting,
            _ => Presence::Reconnecting,
        };
        let was_active = self.is_active(pid);
        if let Err(e) = self.reestablish_stuck(info).await {
            self.log.debug(&format!(
                "connection retry for {pid} failed to build: {e}; counting it as an attempt"
            ));
            if let Some(l) = self.links.get_mut(pid) {
                l.attempts = attempts;
            }
            return self.on_stuck(pid, generation, "retry failed").await;
        }
        if !self.builds.builds.contains_key(pid)
            && self.links.get(pid).is_some_and(|l| l.generation == generation)
        {
            // Nothing replaced the stuck link: the rebuild was declined. The
            // link's watchdog already fired and nothing else will move this
            // ladder, so the rung ends it: a rung either rebuilds the stuck
            // link or ends it. Left in place, a link that never proved its
            // peer held its peer connection until shutdown.
            self.log.debug(&format!(
                "tunlion: STALL-REBUILD-DECLINED peer={pid} attempts={attempts}: \
                 no rebuild started for the stuck link, ending its ladder"
            ));
            self.end_stuck_ladder(pid, false, "declined");
            return Ok(was_active);
        }
        if self.builds.builds.contains_key(pid) {
            if let Some((name, secret)) = &secret {
                self.note_binding(pid, (name.clone(), secret.clone()));
            }
            if was_active {
                self.note_active(pid);
            }
            if let Some(l) = self.links.get_mut(pid) {
                l.attempts = attempts;
                l.presence = prev;
            }
            return Ok(false);
        }
        if let Some(nl) = self.links.get_mut(pid) {
            nl.attempts = attempts;
            nl.expected_secret = secret;
            nl.presence = prev;
        }
        if was_active {
            self.active = Some(pid.to_string());
        }
        Ok(false)
    }

}
