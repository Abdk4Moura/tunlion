//! The store lane: peer-triggered durable writes and receive completions
//! queued off the loop, applied on a later loop pass (`Ev::BuildWake`).

use super::*;

/// One fleet-hello binding record (`fhello-bind`) or verdict (`fhello-verdict`).
/// Always at debug; also appended, with a wall-clock millisecond stamp, to the
/// file named by `TUNLION_FLEET_HELLO_TRACE` when set, so a gate can print the
/// owner's decisions on failure without raising the whole daemon's verbosity.
/// Best effort: a write that fails is dropped, never surfaced as an error.
/// A durable store write a peer's message asked for, finished off the loop,
/// with what the loop still has to do about it.
pub(super) enum StoreDone {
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
    /// A local discovery hello was checked against the paired devices and,
    /// for one, its addresses stored (`LanService::learn`).
    LanLearned { pid: String, name: String, paired: bool, learned: bool },
    /// A local discovery round was planned (`lan_dial_plan`): the paired
    /// devices, read from devices.json, with the addresses to dial each at,
    /// read from the LAN peer file. The loop dials those it still has no link
    /// to, judged against the same store read. `beacon` names the device a beacon was heard from (that round
    /// plans only it); `None` is the periodic round.
    LanDialPlanned {
        beacon: Option<String>,
        offline: bool,
        plan: crate::lan_glue::DialPlan,
    },
    /// The store read warm-link control requests wait for: read `seq`.
    CtlRead { seq: super::held_reads::ReadSeq, view: crate::conn::StoreView },
    /// The arm gate's reads: the enrollment channel of the owner key (none on
    /// a device that holds no owner key) and whether any invitation is armed.
    ArmGateRead { channel: Option<String>, armed: bool },
    /// The loop's store facts were rebuilt off the loop.
    FactsRefreshed,
    /// The store read the held events wait for (held_reads.rs): read `seq`,
    /// the view they are handled against and the prune of the held pairs.
    HeldRead {
        seq: super::held_reads::ReadSeq,
        view: crate::conn::StoreView,
        pruned: Vec<(String, String)>,
        gone: HashSet<String>,
    },
    /// The devices scan's store reads (devices_scan.rs): scan `seq`.
    DevicesScanned { seq: super::held_reads::ReadSeq, facts: super::devices_scan::ScanFacts },
    /// The store and settings one warm-hold tick decides on: read `seq`.
    WarmRead {
        seq: super::held_reads::ReadSeq,
        view: crate::conn::StoreView,
        settings: crate::conn::WarmSettings,
    },
    /// A read queued with `StoreLane::read` whose job panicked: it will never
    /// come back, and what waited for it must be read again. With the panic's
    /// message.
    ReadLost(ReadLost, String),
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
    /// A link's provisional identity record was cleared when the link ended.
    ProvisionalCleared,
    /// A verified `identity-expose` was recorded (the provisional identity
    /// record). The loop marks the link proven only now,
    /// after the write, and only while the challenge it answered (`nonce`)
    /// is still the one held for the link.
    IdentityExposed {
        pid: String,
        nonce: Option<[u8; 32]>,
        cert: identity::DeviceCert,
        record: ExposeRecord,
        /// The DTLS fingerprints of the link the proof was checked on.
        fps: Option<(String, String)>,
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
    /// One incoming access-object gossip message was processed off the loop.
    GossipApplied {
        pid: String,
        outgoing: Vec<Value>,
        inserted: usize,
        /// Whether any inserted object changes a decision
        /// (`access_store::any_changes_decisions`): what a change of
        /// decisions sets in motion on the loop follows this, not `inserted`.
        changed_decisions: bool,
        newly_cut_devices: Vec<[u8; 32]>,
        tamper_alert: Option<(String, String, u64)>,
        propagate_to: Vec<(String, Value)>,
        /// What the peer's message proved it holds (a waiting `access-sync`).
        covers: crate::access_store::PeerCovers,
    },
    /// Outbound gossip fingerprint messages prepared off the loop.
    GossipOutbound {
        messages: Vec<(String, Value)>,
    },
    /// A record appended of what was served (`kind`: History), and the
    /// gossip that offers it to the owner's devices.
    Recorded {
        kind: tunlion_objects::Kind,
        messages: Vec<(String, Value)>,
    },
    /// The periodic access tick: gossip to send, the auth-key and mesh
    /// channels to listen on, and key-joined peers whose membership ended.
    AccessTick {
        messages: Vec<(String, Value)>,
        authkey_channels: std::collections::BTreeSet<String>,
        mesh_channel: Option<String>,
        lapsed_devices: Vec<([u8; 32], &'static str)>,
    },
    /// Local access store changed (CLI `access-sync`): cut newly frozen/removed
    /// peers, refresh L3 gate, sync authkey/mesh channels, and gossip to live peers.
    AccessSynced {
        req: Req,
        newly_cut_devices: Vec<[u8; 32]>,
        gossip_messages: Vec<(String, Value)>,
        authkey_channels: std::collections::BTreeSet<String>,
        mesh_channel: Option<String>,
        lapsed_devices: Vec<([u8; 32], &'static str)>,
    },
    /// A `tunlion set` change reached the daemon and the loop's facts were
    /// rebuilt: apply the key and answer.
    ReconfigureSynced { req: Req },
    /// Off-loop auth-key challenge/redemption result ready to send to `pid`.
    AuthKeyHandled {
        pid: String,
        reply: Value,
        /// The transport the request arrived on. The reply goes back on THIS
        /// one, not on whatever the pid maps to when the store job finishes:
        /// a reconnect or adoption in between must not lose an admission.
        transport: Option<std::sync::Arc<dyn filament_transport::net::Transport>>,
        gossip_messages: Vec<(String, Value)>,
        newly_cut_devices: Vec<[u8; 32]>,
        authkey_channels: Option<std::collections::BTreeSet<String>>,
    },
    /// Verified ephemeral auth-key departure recorded as `Object::Left`.
    AuthKeyDeparted {
        device: [u8; 32],
        gossip_messages: Vec<(String, Value)>,
        newly_cut_devices: Vec<[u8; 32]>,
    },
    /// An `l3-announce`'s store checks (pinned cert, provisional promotion,
    /// route grants) ran off the loop. Install only if the link generation
    /// and announce sequence are still the ones this check ran for.
    #[cfg(feature = "mesh")]
    L3AnnounceChecked(L3AnnounceChecked),
}

/// The result of an announce's off-loop store checks.
#[cfg(feature = "mesh")]
pub(super) enum L3AnnounceOutcome {
    /// Checks passed; subnets to install (possibly empty: a withdrawal).
    Proceed {
        /// What [`crate::mesh::decide_route`] said of each prefix.
        acceptance: crate::mesh::RouteAcceptance,
        /// The verified advertised set, kept so a later grant or revoke, or
        /// a change of this device's own networks, is judged again
        /// (`l3_route_rejudge`) without waiting for the next announce.
        advertised: Vec<String>,
    },
    /// The access store was busy: install the peer, keep its subnet routes.
    Busy,
    /// The overlay key does not match the pinned certificate for `who`.
    RefuseMismatch(String),
    /// The provisional identity does not match the overlay key.
    RefusePromote { who: String, message: String },
    /// The takeover guard refused the provisional promotion write.
    RefuseTakeover { message: String },
    /// The access engine does not count the announcing device a member, and
    /// the link has no pair secret of its own: presence buys no route.
    RefuseNotMember { message: String },
    /// A member that joined with a group key: its announce is no refusal and
    /// it gets no overlay route.
    MemberNoRoute { message: String },
}

/// One checked announce, carried from the handler to its completion.
#[cfg(feature = "mesh")]
pub(super) struct L3AnnounceChecked {
    pub(super) pid: String,
    pub(super) transport_id: u64,
    pub(super) transport: std::sync::Arc<dyn filament_transport::net::Transport>,
    pub(super) ann: filament_overlay::Announce,
    pub(super) ip: std::net::Ipv6Addr,
    pub(super) cb: Vec<u8>,
    pub(super) who: String,
    pub(super) l3_name: String,
    pub(super) outcome: L3AnnounceOutcome,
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
/// Which read was lost, and its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadLost {
    Held(super::held_reads::ReadSeq),
    Ctl(super::held_reads::ReadSeq),
    Scan(super::held_reads::ReadSeq),
    Warm(super::held_reads::ReadSeq),
}

impl ReadLost {
    /// The kind of read, as said in the log and in `read_lane`.
    pub(super) fn kind(self) -> &'static str {
        match self {
            ReadLost::Held(_) => "held-event",
            ReadLost::Ctl(_) => "warm-link request",
            ReadLost::Scan(_) => "devices scan",
            ReadLost::Warm(_) => "warm-hold",
        }
    }
}

impl StoreDone {
    /// The variant's name, for a mark that names a slow application.
    pub(super) fn label(&self) -> &'static str {
        match self {
            #[cfg(feature = "fleet")]
            StoreDone::FleetIndexed { .. } => "FleetIndexed",
            StoreDone::LanLearned { .. } => "LanLearned",
            StoreDone::LanDialPlanned { .. } => "LanDialPlanned",
            StoreDone::CtlRead { .. } => "CtlRead",
            StoreDone::ArmGateRead { .. } => "ArmGateRead",
            StoreDone::FactsRefreshed { .. } => "FactsRefreshed",
            StoreDone::HeldRead { .. } => "HeldRead",
            StoreDone::DevicesScanned { .. } => "DevicesScanned",
            StoreDone::WarmRead { .. } => "WarmRead",
            StoreDone::ReadLost { .. } => "ReadLost",
            StoreDone::Departed { .. } => "Departed",
            StoreDone::CertRenewed { .. } => "CertRenewed",
            StoreDone::CertAdopted { .. } => "CertAdopted",
            StoreDone::ProvisionalCleared { .. } => "ProvisionalCleared",
            StoreDone::IdentityExposed { .. } => "IdentityExposed",
            StoreDone::Swept { .. } => "Swept",
            StoreDone::RecvCompleted { .. } => "RecvCompleted",
            StoreDone::GossipApplied { .. } => "GossipApplied",
            StoreDone::GossipOutbound { .. } => "GossipOutbound",
            StoreDone::Recorded { .. } => "Recorded",
            StoreDone::AccessTick { .. } => "AccessTick",
            StoreDone::AccessSynced { .. } => "AccessSynced",
            StoreDone::ReconfigureSynced { .. } => "ReconfigureSynced",
            StoreDone::AuthKeyHandled { .. } => "AuthKeyHandled",
            StoreDone::AuthKeyDeparted { .. } => "AuthKeyDeparted",
            #[cfg(feature = "mesh")]
            StoreDone::L3AnnounceChecked { .. } => "L3AnnounceChecked",
        }
    }

    /// Did the job that finished change what the loop's facts hold, so they
    /// are rebuilt on the next pass? The reads, and the facts' own rebuild,
    /// change nothing.
    pub(super) fn marks_facts_due(&self) -> bool {
        if let StoreDone::Recorded { kind, .. } = self {
            return crate::access_store::changes_decisions(*kind);
        }
        // Gossip that brought only audit records changed no decision (the
        // same one rule): the facts catch up on their periodic rebuild.
        if let StoreDone::GossipApplied { changed_decisions, .. } = self {
            return *changed_decisions;
        }
        !matches!(
            self,
            StoreDone::FactsRefreshed
                | StoreDone::ReconfigureSynced { .. }
                | StoreDone::ArmGateRead { .. }
                | StoreDone::HeldRead { .. }
                | StoreDone::CtlRead { .. }
                | StoreDone::WarmRead { .. }
                | StoreDone::DevicesScanned { .. }
                | StoreDone::LanDialPlanned { .. }
                | StoreDone::ReadLost(..)
        )
    }
}

pub(super) struct StoreLane {
    pub(super) jobs: mpsc::UnboundedSender<(&'static str, LaneJob)>,
    pub(super) done: Arc<std::sync::Mutex<Vec<StoreDone>>>,
    /// The job running now: its label and when it started. Only watched
    /// (`LaneWatch`); nothing is ever replaced on it.
    running: Arc<std::sync::Mutex<Option<(&'static str, Instant)>>>,
}

/// One lane job. `None` is a job that panicked: nothing to apply.
pub(super) type LaneJob = std::pin::Pin<Box<dyn std::future::Future<Output = Option<StoreDone>> + Send>>;

/// A panic's message, as far as it says one.
pub(super) fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_else(|| "a panic with no message".to_string())
}

impl StoreLane {
    pub(super) fn start(wake: mpsc::UnboundedSender<Ev>) -> Self {
        let (jobs, mut rx) = mpsc::unbounded_channel::<(&'static str, LaneJob)>();
        let done: Arc<std::sync::Mutex<Vec<StoreDone>>> = Default::default();
        let running: Arc<std::sync::Mutex<Option<(&'static str, Instant)>>> = Default::default();
        let out = done.clone();
        let now_running = running.clone();
        tokio::spawn(async move {
            while let Some((label, job)) = rx.recv().await {
                *now_running.lock().unwrap_or_else(|e| e.into_inner()) = Some((label, Instant::now()));
                let d = job.await;
                *now_running.lock().unwrap_or_else(|e| e.into_inner()) = None;
                if let Some(d) = d {
                    out.lock().unwrap_or_else(|e| e.into_inner()).push(d);
                    // Any event ends the loop's wait; this one means nothing
                    // else (see Ev::BuildWake).
                    let _ = wake.send(Ev::BuildWake);
                }
            }
        });
        Self { jobs, done, running }
    }

    /// The job running now: its label and how long it has run.
    pub(super) fn running_for(&self) -> Option<(&'static str, Duration)> {
        let r = *self.running.lock().unwrap_or_else(|e| e.into_inner());
        r.map(|(label, at)| (label, Instant::now().saturating_duration_since(at)))
    }

    /// Queue a write. `label` names it where a stuck job is reported (the
    /// lane watch, `cap-status`), so a blocked lane says what blocks it.
    pub(super) fn write(&self, label: &'static str, job: impl FnOnce() -> StoreDone + Send + 'static) {
        let _ = self
            .jobs
            .send((label, Box::pin(async move { crate::sim_rt::run_blocking(job).await.ok() })));
    }

    /// Queue a read that something waits for: `lost` is what comes back when
    /// the job panics, so a lost read is reported as one, never inferred
    /// from how long it has taken.
    pub(super) fn read(&self, lost: ReadLost, job: impl FnOnce() -> StoreDone + Send + 'static) {
        let job = move || std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
        let _ = self.jobs.send((
            lost.kind(),
            Box::pin(async move {
                Some(match crate::sim_rt::run_blocking(job).await {
                    Ok(Ok(done)) => done,
                    Ok(Err(p)) => StoreDone::ReadLost(lost, panic_message(p.as_ref())),
                    Err(e) => StoreDone::ReadLost(lost, e.to_string()),
                })
            }),
        ));
    }

    /// Queue an async job. It runs as its own task, so a panic in it is
    /// contained (the job yields nothing) and the lane goes on.
    /// `label` names the job, as for [`write`](Self::write).
    pub(super) fn run(&self, label: &'static str, job: impl std::future::Future<Output = StoreDone> + Send + 'static) {
        let _ = self
            .jobs
            .send((label, Box::pin(async move { tokio::spawn(job).await.ok() })));
    }

    pub(super) fn take_done(&self) -> Vec<StoreDone> {
        std::mem::take(&mut *self.done.lock().unwrap_or_else(|e| e.into_inner()))
    }
}
