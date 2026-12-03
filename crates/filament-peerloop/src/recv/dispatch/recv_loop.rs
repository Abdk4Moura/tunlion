//! The receive loop's state and its pass.
//!
//! `recv_run` sets up a receive (signaling, the control socket, the
//! connection, L3) and then runs [`RecvLoop::pass`] until it says the receive
//! is over. Everything a pass keeps for the next one lives in [`RecvLoop`],
//! grouped by concern; a pass, and each of its phases, destructures the
//! fields it uses, so the code reads as it did when it was one function's
//! locals.
//!
//! A phase tells the pass what to do next with a [`Step`]: go on, start the
//! next pass now (the loop's old `continue`), or leave the loop (its old
//! `return Ok(())`). An error leaves the loop as it did, through `?`.

use super::*;

/// What a phase tells the pass to do next.
#[must_use]
pub(super) enum Step {
    /// Go on with the rest of this pass.
    Proceed,
    /// Start the next pass now: what was a `continue` of the loop.
    NextPass,
    /// The receive is over: what was a `return Ok(())` from the loop.
    Exit,
}

/// The parts of [`RecvCleanup`] the loop writes while it runs. The connection
/// and the receive state are borrowed from it too ([`RecvLoop::conn`],
/// [`RecvLoop::st`]), so the cleanup still finds them when the loop ends.
pub(super) struct LoopCleanup<'a> {
    pub(super) tasks: &'a mut crate::recv::lifecycle::Tasks,
    pub(super) watchdog: &'a mut crate::recv::lifecycle::LoopWatchdog,
    pub(super) signaling: &'a mut Option<filament_signal::Client>,
}

/// What this receive was asked to do: the command's arguments and the
/// settings fixed when it started. The loop reads them; the few it changes
/// (`code`, `dir`, the shell policy and account) are what a live
/// reconfigure or a claimed code rewrites.
pub(super) struct RunArgs<'a> {
    pub(super) server: &'a str,
    pub(super) code: Option<String>,
    pub(super) dir: PathBuf,
    pub(super) yes: bool,
    pub(super) keep_open: bool,
    pub(super) timeout: Option<u64>,
    pub(super) expect_sha256: Option<String>,
    // Read only by the control socket's live reconfigure (Unix).
    #[cfg(unix)]
    pub(super) relay: bool,
    pub(super) remember: Option<String>,
    pub(super) daemon: bool,
    pub(super) output: Option<String>,
    pub(super) shell_policy: ShellPolicy,
    pub(super) shell_user: Option<String>,
    #[cfg(unix)]
    pub(super) no_proxy_fallback: bool,
    pub(super) transport_context: filament_transport::TransportContext,
    pub(super) report: RecvReport,
    pub(super) stop: &'a crate::driver::Cancellation,
    pub(super) to_stdout: bool,
    pub(super) my_uid: String,
    pub(super) l2_launch: bool,
    pub(super) quiet_window: Duration,
    pub(super) fleet_offer_grace: Duration,
    pub(super) fleet_trace: Option<PathBuf>,
    pub(super) signaling_self_heal: bool,
    pub(super) receive_started: Instant,
}

/// The code receive: the PAKE ceremonies, the identity challenge that
/// follows them, and what the claimed code still covers.
pub(super) struct CodeClaim {
    pub(super) paired: bool,
    pub(super) sender_cancelled: Option<String>,
    pub(super) code_claimed: bool,
    pub(super) session_parts: Vec<crate::recv::transfer_truth::SessionPart>,
    pub(super) claim_in_flight: bool,
    pub(super) claim_held_room: Option<String>,
    pub(super) code_only: bool,
    pub(super) recv_code_path: bool,
    pub(super) recv_pake_template: Option<(String, String)>,
    pub(super) identity_nonces: HashMap<String, ([u8; 32], Instant, [u8; 32])>,
    pub(super) recv_pending_direct: HashMap<String, (Vec<String>, Option<String>, Option<String>, u8)>,
    pub(super) recv_identity_hold: HashMap<String, Instant>,
    pub(super) recv_identity_resent: HashMap<String, Instant>,
    pub(super) recv_pake_done: bool,
    pub(super) recv_code_rebuilt_said: bool,
    pub(super) code_authority_cache: CodeAuthorityCache,
    pub(super) recv_pake_budget: Duration,
    pub(super) recv_pake_overall_deadline: Option<Instant>,
    pub(super) recv_pake_heard: bool,
}

/// Fleet admission per link: the channel bindings and their epochs, the
/// hellos and offers waiting for one, and the writes in flight for them.
pub(super) struct FleetLinks {
    pub(super) bind_ours: HashMap<String, Vec<u8>>,
    pub(super) bind_theirs: HashMap<String, Vec<u8>>,
    pub(super) bind_source: HashMap<String, net::SourceId>,
    pub(super) bind_resets: HashMap<String, u32>,
    pub(super) bind_epoch: HashMap<String, fleet_bind::Epoch>,
    pub(super) bind_challenge: HashMap<String, fleet_bind::Challenge>,
    pub(super) bind_retired: HashMap<String, fleet_bind::Retired>,
    pub(super) fleet_unverified_said: HashSet<(String, u32)>,
    pub(super) fleet_pending: HashSet<String>,
    pub(super) fleet_arm_at: HashMap<String, Instant>,
    pub(super) fleet_verified: HashSet<String>,
    #[cfg(feature = "fleet")]
    pub(super) fleet_indexing: HashSet<[u8; 32]>,
    pub(super) cert_renewing: HashSet<[u8; 32]>,
    pub(super) exposing: HashSet<String>,
    pub(super) fleet_deferred_offers: Vec<(String, DeferredControl, Instant)>,
    pub(super) fleet_unlisted_hellos: HashMap<String, DeferredControl>,
    pub(super) fleet_standing: fleet_bind::Standing,
    pub(super) brokered: HashMap<String, (String, crate::recv::revocation::BrokeredBy)>,
    pub(super) brokered_pids: HashMap<String, crate::recv::revocation::BrokeredBy>,
    pub(super) known_channels: HashSet<String>,
}

/// Forgets and revokes: what the last sweep saw, who waits for the next,
/// and the channels, secrets and peers it ended.
pub(super) struct Revocation {
    pub(super) revocation_snap: Option<(String, String)>,
    pub(super) revocation_sweep_now: bool,
    pub(super) expired_unrouted: HashSet<String>,
    pub(super) revoked_secrets: HashSet<String>,
    pub(super) forgotten_channels: HashSet<String>,
    pub(super) unrecognized_pids: HashSet<String>,
    pub(super) revocation_waiters: Vec<Req>,
    pub(super) revocation_reads: Arc<dyn crate::recv::ports::RevocationReads>,
}

/// The store lanes and the reads in flight on them (held_reads.rs): the
/// events and requests that wait for a read, and the answers that wait for
/// earlier reads to be handled.
pub(super) struct StoreReads {
    pub(super) store_lane: StoreLane,
    pub(super) recv_lane: StoreLane,
    pub(super) read_lane: StoreLane,
    pub(super) scan_in_flight: held_reads::ReadSlot<(bool, Vec<Req>)>,
    /// The warm-hold tick's read in flight, and the read back and waiting
    /// for the tick to run on it (phases/upkeep.rs, `warm_hold`).
    pub(super) warm_in_flight: held_reads::ReadSlot<()>,
    pub(super) warm_ready: Option<(held_reads::ReadSeq, crate::conn::StoreView, crate::conn::WarmSettings)>,
    pub(super) read_seqs: held_reads::ReadSeqs,
    pub(super) revocation_answers: held_reads::AfterReads<(Req, Value)>,
    pub(super) held: held_reads::HeldReads,
    pub(super) ctl_reads: held_reads::ReadBatch<Req>,
    pub(super) read_losses: held_reads::ReadLosses,
    pub(super) lane_watch: held_reads::LaneWatch,
    pub(super) access_cache: crate::access_store::SharedAccessStore,
    pub(super) bootstrap_objects: BootstrapStaging,
    pub(super) gossip_rate: HashMap<String, (Instant, u32)>,
    pub(super) safety_probe_rate: HashMap<String, (Instant, u32)>,
    pub(super) denied_history_rate: HashMap<[u8; 32], Instant>,
}

const MAX_BOOTSTRAP_ROOTS: usize = 2;
const MAX_BOOTSTRAP_OBJECTS_TOTAL: usize = 2048;
const BOOTSTRAP_STAGING_TTL: Duration = Duration::from_secs(120);

pub(super) struct BootstrapBucket {
    pub(super) endorsement: crate::access_store::MigrationEndorsement,
    pub(super) objects: Vec<Vec<u8>>,
    pub(super) seen: HashSet<tunlion_objects::Hash>,
    pub(super) updated: Instant,
}

#[derive(Default)]
pub(super) struct BootstrapStaging {
    roots: HashMap<tunlion_objects::Hash, BootstrapBucket>,
    total_objects: usize,
}

impl BootstrapStaging {
    pub(super) fn prune_expired(&mut self, now: Instant) {
        let mut dropped = 0usize;
        self.roots.retain(|_, b| {
            let keep = now.duration_since(b.updated) <= BOOTSTRAP_STAGING_TTL;
            if !keep {
                dropped += b.objects.len();
            }
            keep
        });
        self.total_objects = self.total_objects.saturating_sub(dropped);
    }

    pub(super) fn has_root(&self, root: &tunlion_objects::Hash) -> bool {
        self.roots.contains_key(root)
    }

    pub(super) fn record_endorsement(
        &mut self,
        root: tunlion_objects::Hash,
        endorsement: crate::access_store::MigrationEndorsement,
        now: Instant,
    ) -> bool {
        self.prune_expired(now);
        if let Some(bucket) = self.roots.get_mut(&root) {
            bucket.endorsement = endorsement;
            bucket.updated = now;
            return true;
        }
        if self.roots.len() >= MAX_BOOTSTRAP_ROOTS {
            return false;
        }
        self.roots.insert(
            root,
            BootstrapBucket {
                endorsement,
                objects: Vec::new(),
                seen: HashSet::new(),
                updated: now,
            },
        );
        true
    }

    pub(super) fn stage_objects(
        &mut self,
        root: tunlion_objects::Hash,
        endorsement: Option<crate::access_store::MigrationEndorsement>,
        objects: Vec<Vec<u8>>,
        now: Instant,
    ) -> Option<(crate::access_store::MigrationEndorsement, Vec<Vec<u8>>)> {
        self.prune_expired(now);
        if let Some(end) = endorsement {
            if !self.record_endorsement(root, end, now) {
                return None;
            }
        }
        let bucket = self.roots.get_mut(&root)?;
        bucket.updated = now;
        for raw in objects {
            if self.total_objects >= MAX_BOOTSTRAP_OBJECTS_TOTAL {
                break;
            }
            let Ok(signed) = tunlion_objects::Signed::decode(&raw) else {
                continue;
            };
            if bucket.seen.insert(signed.hash()) {
                bucket.objects.push(raw);
                self.total_objects += 1;
            }
        }
        Some((bucket.endorsement.clone(), bucket.objects.clone()))
    }

    pub(super) fn clear(&mut self) {
        self.roots.clear();
        self.total_objects = 0;
    }
}

/// The signaling self-heal: when the server was last heard, the reconnect
/// in flight and its backoff, and what was said about it.
pub(super) struct SignalingHeal {
    pub(super) last_signaling: Instant,
    pub(super) signaling_down_since: Option<Instant>,
    pub(super) reconnect_attempt: u32,
    pub(super) last_reconnect_try: Instant,
    pub(super) reconnect_wait: Duration,
    pub(super) signaling_up_since: Option<Instant>,
    pub(super) down_reason: String,
    pub(super) probed_silence: Option<Instant>,
    pub(super) signaling_log: signaling_health::LogCollapse,
    pub(super) health: signaling_health::Health,
    pub(super) reconnect_task: Option<tokio::task::JoinHandle<anyhow::Result<filament_signal::Client>>>,
}

/// The L3 overlay: the tunnel, the announces seen, and its status.
pub(super) struct MeshState {
    pub(super) l3: Option<Arc<dyn MeshTunnel>>,
    #[cfg(feature = "mesh")]
    pub(super) l3_seen: HashMap<String, Announce>,
    #[cfg(feature = "mesh")]
    pub(super) l3_verified: HashMap<String, [u8; 32]>,
    #[cfg(feature = "mesh")]
    pub(super) l3_status: L3Status,
    pub(super) l3_status_json: Value,
    #[cfg(feature = "mesh")]
    pub(super) last_l3_tick: Instant,
    #[cfg(feature = "mesh")]
    pub(super) l3_state_job: Option<tokio::task::JoinHandle<()>>,
    pub(super) last_expose_tick: Instant,
}

/// The periodic phases' clocks and the jobs they started off the loop.
pub(super) struct Ticks {
    pub(super) lan_started: Instant,
    pub(super) last_lan_dial: Option<Instant>,
    pub(super) last_quiet: Option<Instant>,
    pub(super) digest_epoch_fresh: bool,
    pub(super) digest_alone: bool,
    pub(super) last_state_ping: Instant,
    pub(super) state_pings: HashMap<String, tokio::task::JoinHandle<()>>,
    pub(super) stuck_while_connecting: u32,
    pub(super) wedge_hint_shown: bool,
    pub(super) last_devices_scan: Instant,
    pub(super) last_mount_check: Instant,
    pub(super) last_warm_hold_tick: Instant,
    pub(super) last_watchdog: Instant,
    pub(super) last_link_health: Instant,
    pub(super) last_liveness_observe: Instant,
    pub(super) last_sweep: Instant,
    pub(super) sweep_job: Option<tokio::task::JoinHandle<(usize, Option<String>)>>,
    pub(super) lan_state_job: Option<tokio::task::JoinHandle<()>>,
    pub(super) lan_round_planning: Option<Instant>,
    pub(super) lan_beacon_planning: HashMap<String, Instant>,
    pub(super) delisted_problem_said: bool,
    pub(super) last_renewal_check: Instant,
    pub(super) last_route_reconcile: Instant,
    pub(super) last_wg_check: Instant,
    pub(super) last_roster_push: Instant,
    pub(super) last_gossip: Instant,
    pub(super) gossip_cursor: usize,
    pub(super) settle_ticks: u32,
}

/// Everything the receive loop keeps from one pass to the next. `recv_run`
/// builds it once; each pass and each of its phases destructures the fields
/// it uses, so a handler reads like the inline code it was.
pub(super) struct RecvLoop<'a> {
    pub(super) log: Arc<dyn LogSink>,
    pub(super) host: Arc<dyn HostServices>,
    pub(super) ports: RecvPorts,
    pub(super) cleanup: LoopCleanup<'a>,
    pub(super) conn: &'a mut Conn,
    pub(super) st: &'a mut RecvState,
    pub(super) sio: filament_signal::Client,
    pub(super) sess: Session,
    pub(super) tx: mpsc::UnboundedSender<Ev>,
    pub(super) rx: mpsc::UnboundedReceiver<Ev>,
    pub(super) ctl_rx: mpsc::UnboundedReceiver<Req>,
    pub(super) devices: Vec<(String, String)>,
    pub(super) sync_tasks: SyncTasks,
    pub(super) writer_tasks: WriterTasks,
    pub(super) loop_budget: test_hooks::LoopBudget,
    pub(super) l2_enabled: bool,
    pub(super) l2_muxes: HashMap<String, Arc<l2::Mux>>,
    pub(super) pty_bindings: HashMap<String, HashMap<u32, String>>,
    pub(super) parked_opens: Vec<ParkedOpen>,
    pub(super) sender_exhausted: bool,
    pub(super) run: RunArgs<'a>,
    pub(super) claim: CodeClaim,
    pub(super) fleet: FleetLinks,
    pub(super) revoke: Revocation,
    pub(super) reads: StoreReads,
    pub(super) sig: SignalingHeal,
    pub(super) mesh: MeshState,
    pub(super) ticks: Ticks,
}

/// Go on with the pass, or return what a phase said to do instead.
macro_rules! step {
    ($e:expr) => {
        match $e {
            Step::Proceed => {}
            other => return Ok(other),
        }
    };
}

/// What the wait for the next event woke for.
pub(super) enum Woke {
    /// A request on the control socket (none when the socket closed).
    Ctl(Option<Req>),
    /// An event, or none: a tick.
    Event(Option<Ev>),
}

impl RecvLoop<'_> {
    /// One pass of the receive loop: the phases in their order, then the
    /// event's handler. A phase that ends the pass early (the loop's old
    /// `continue`) or the receive (its old `return Ok(())`) says so with a
    /// [`Step`]; an error ends the receive through `?`.
    pub(super) async fn pass(&mut self) -> Result<Step> {
        self.prelude().await?;
        let (woke, from_ready, ready_view) = self.wait().await?;
        let ev = match woke {
            Woke::Ctl(req) => {
                self.ctl_request(req).await;
                None
            }
            Woke::Event(ev) => ev,
        };
        let (ev, ready_view) = self.admit_event(ev, from_ready, ready_view);
        self.store_lane().await?;
        self.ctl_ready().await;
        self.parked_opens().await;
        self.session_tick().await?;
        self.signaling_heal(&ev).await;
        self.upkeep().await?;
        self.completion_sweep().await?;
        self.stall_watch().await;
        self.upgrade_prober().await;
        step!(self.exit_checks().await?);
        let Some((ev, event_source)) = ev else { return Ok(Step::NextPass) };
        self.fleet_gates().await?;
        self.handle(ev, event_source, ready_view).await
    }

    /// The periodic upkeep, in its order (phases/upkeep.rs).
    async fn upkeep(&mut self) -> Result<()> {
        self.link_health().await;
        self.liveness().await;
        self.sweep().await;
        self.wg_reconcile().await;
        self.route_reconcile().await;
        self.cert_renewal().await;
        self.roster_push();
        self.object_gossip();
        self.mount_health().await;
        self.lan_dial().await;
        self.warm_hold().await;
        self.devices_scan();
        self.reap();
        self.direct_fallback().await?;
        self.l3_tick();
        self.expose_reload().await;
        self.state_ping();
        Ok(())
    }
}
