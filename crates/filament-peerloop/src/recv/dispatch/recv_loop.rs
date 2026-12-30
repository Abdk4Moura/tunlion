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
    // Read only by the control socket's live reconfigure.
    pub(super) relay: bool,
    pub(super) remember: Option<String>,
    pub(super) daemon: bool,
    pub(super) output: Option<String>,
    pub(super) shell_user: Option<String>,
    pub(super) no_proxy_fallback: bool,
    pub(super) transport_context: filament_transport::TransportContext,
    pub(super) report: RecvReport,
    pub(super) stop: &'a crate::driver::Cancellation,
    pub(super) to_stdout: bool,
    pub(super) my_uid: String,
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
    pub(super) recv_pending_direct: HashMap<String, (Vec<String>, Option<String>, Option<String>)>,
    pub(super) recv_identity_hold: HashMap<String, Instant>,
    pub(super) recv_identity_resent: HashMap<String, Instant>,
    pub(super) recv_pake_done: bool,
    pub(super) recv_code_rebuilt_said: bool,
    pub(super) code_authority_cache: CodeAuthorityCache,
    pub(super) recv_pake_budget: Duration,
    pub(super) recv_pake_overall_deadline: Option<Instant>,
    pub(super) recv_pake_heard: bool,
    /// A candidate refused for running a pairing without the current key
    /// exchange: if nobody else authenticates, that is the reason to give.
    pub(super) recv_old_peer: bool,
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
    pub(super) fleet_arm_owed: HashMap<String, OwedArm>,
    pub(super) fleet_verified: HashSet<String>,
    #[cfg(feature = "fleet")]
    pub(super) fleet_indexing: HashSet<[u8; 32]>,
    /// Verified siblings whose named record is owed: the hello came while
    /// the access-store snapshot was stale (`handlers::control_fleet::
    /// SiblingRecord::WhenNamed`). Written by `retry_owed_sibling_records`.
    #[cfg(feature = "fleet")]
    pub(super) fleet_record_owed: HashMap<[u8; 32], handlers::control_fleet::OwedRecord>,
    pub(super) cert_renewing: HashSet<[u8; 32]>,
    pub(super) exposing: HashSet<String>,
    /// Links whose proof wrote a provisional identity record (`peer-<sid>`):
    /// the record lives as long as its link, and the loop clears it when the
    /// link ends (`fleet_gates`).
    pub(super) provisional_held: HashSet<String>,
    pub(super) fleet_deferred_offers: Vec<(String, DeferredControl, Instant)>,
    pub(super) fleet_unlisted_hellos: HashMap<String, DeferredControl>,
    /// Links whose fleet hello was refused for a key this store did not know
    /// yet (pid -> that key): greeted again when the key's enrolment arrives
    /// (phases/upkeep.rs `regreet_enrolled`).
    pub(super) fleet_awaiting_enrol: HashMap<String, [u8; 32]>,
    pub(super) fleet_standing: fleet_bind::Standing,
    pub(super) brokered: HashMap<String, (String, crate::recv::revocation::BrokeredBy)>,
    pub(super) brokered_pids: HashMap<String, crate::recv::revocation::BrokeredBy>,
    pub(super) known_channels: HashSet<String>,
}

/// Forgets and revokes: what the last sweep saw, who waits for the next,
/// A membership change being CONFIRMED (CLI `access-sync`): the request is
/// answered when every link the daemon told has sent back a fingerprint equal
/// to its own (the member applied the change), or the link is gone. No timer:
/// the two events are the only ways it ends.
pub(super) struct AccessSyncWaiter {
    pub(super) req: Req,
    /// The links told and not yet heard from: pid -> the device's key.
    pub(super) pending: std::collections::BTreeMap<String, [u8; 32]>,
    pub(super) confirmed: Vec<[u8; 32]>,
    pub(super) lost: Vec<[u8; 32]>,
    /// Links the sync closed (members it cut).
    pub(super) closed: usize,
    /// Links still proving who they are when the sync was asked
    /// ([`crate::conn::access_sync_proving_until`]): pid -> the end of its
    /// proof window. Not told by the sync itself (it asks only links Up with
    /// a key): each is told by the fingerprint exchange its link runs once
    /// Up, and the reply waits for it. Left out, such a member was in neither
    /// `confirmed` nor `lost`, and the CLI said it gets the change "when it
    /// reconnects" 100 ms before it held it.
    pub(super) proving: std::collections::BTreeMap<String, Instant>,
    /// Proving links whose fingerprint already matched ours.
    pub(super) covered_early: std::collections::BTreeSet<String>,
}

impl AccessSyncWaiter {
    /// `pid` sent a fingerprint that equals ours: its member holds the change.
    pub(super) fn note_covered(&mut self, pid: &str) {
        if let Some(key) = self.pending.remove(pid) {
            self.confirmed.push(key);
        } else if self.proving.contains_key(pid) {
            self.covered_early.insert(pid.to_string());
        }
    }

    /// Where the proving links stand. `proven(pid)` is the device key of a
    /// link Up with a key, `still(pid)` whether it is still proving within
    /// its window. A proven one is confirmed if its fingerprint already
    /// matched, else waited on as any told link; one that stopped proving
    /// without a key never named its device and is dropped; one past its
    /// window with a key is lost. Pure over the two readings.
    pub(super) fn note_proofs(&mut self, now: Instant, proven: impl Fn(&str) -> Option<[u8; 32]>, still: impl Fn(&str) -> bool) {
        let pids: Vec<String> = self.proving.keys().cloned().collect();
        for pid in pids {
            let until = self.proving[&pid];
            if let Some(key) = proven(&pid) {
                self.proving.remove(&pid);
                if self.covered_early.remove(&pid) {
                    self.confirmed.push(key);
                } else if now >= until {
                    self.lost.push(key);
                } else {
                    self.pending.insert(pid, key);
                }
            } else if !still(&pid) || now >= until {
                self.proving.remove(&pid);
                self.covered_early.remove(&pid);
            }
        }
    }

    /// A link that cannot carry the change now ends its wait
    /// ([`crate::conn::access_sync_carries`], the same answer that chose the
    /// links told): Down or gone (no link is Down), or Dialing. That member
    /// learns the change when it reconnects (gossip), and is reported so. No
    /// timer: the verdict decides.
    pub(super) fn note_verdicts(&mut self, verdict: impl Fn(&str) -> filament_proto::link_liveness::Liveness) {
        use filament_proto::link_liveness::Liveness;
        let gone: Vec<String> = self.pending.keys().filter(|p| !crate::conn::access_sync_carries(verdict(p))).cloned().collect();
        for pid in gone {
            if let Some(key) = self.pending.remove(&pid) {
                self.lost.push(key);
            }
        }
    }

    pub(super) fn done(&self) -> bool {
        self.pending.is_empty() && self.proving.is_empty()
    }

    pub(super) fn reply_json(&self) -> Value {
        let hexes = |keys: &[[u8; 32]]| keys.iter().map(hex::encode).collect::<Vec<_>>();
        json!({ "ok": true, "closed": self.closed, "confirmed": hexes(&self.confirmed), "lost": hexes(&self.lost) })
    }
}

#[cfg(test)]
mod access_sync_proving_tests {
    use super::*;
    use filament_proto::link_liveness::Liveness;

    /// Every keyed link an access-sync is asked with is accounted for: told
    /// and waited on, waited on for its proof, or ended (its member is told
    /// on reconnect, and only then named so). A long-held link that went
    /// Suspect (a few beats unanswered) or back to Proving still holds its
    /// transport, and the waiter waits on such links, but the sync did not
    /// tell them: the owner's `remove` named dovm among the devices that
    /// "will get the change when they reconnect", and dovm held it seconds
    /// later over the same link.
    #[tokio::test]
    async fn every_keyed_link_is_told_proving_or_ended() {
        let (sock, _peer) = crate::control::ControlStream::pair().await.unwrap();
        let mut w = AccessSyncWaiter {
            req: Req { kind: crate::control::ReqKind::AccessSync, sock },
            pending: Default::default(),
            confirmed: Vec::new(),
            lost: Vec::new(),
            closed: 0,
            proving: Default::default(),
            covered_early: Default::default(),
        };
        let states = [Liveness::Dialing, Liveness::Proving, Liveness::Up { rtt_ms: 3 }, Liveness::Suspect, Liveness::Down];
        for (i, v) in states.into_iter().enumerate() {
            let told = crate::conn::access_sync_carries(v);
            let expected = matches!(v, Liveness::Up { .. } | Liveness::Suspect | Liveness::Proving);
            assert_eq!(told, expected, "{v:?}: a link holding its transport is told; one without is not");
            if told {
                w.pending.insert(format!("p{i}"), [i as u8; 32]);
            }
        }
        // The waiter, asked about the same verdicts, waits on every link told.
        w.note_verdicts(|p| states[p[1..].parse::<usize>().unwrap()]);
        assert!(w.lost.is_empty(), "a told link's wait ended on the verdict that told it: {:?}", w.lost);
        assert_eq!(w.pending.len(), 3);
        // Past the proof window a Suspect or Proving link is no longer
        // waited for as proving: only telling it accounts for it.
        let at = Instant::now();
        let now = at + crate::conn::PROOF_IN_FLIGHT + Duration::from_secs(60);
        for v in [Liveness::Suspect, Liveness::Proving] {
            assert!(crate::conn::proving_until(true, v, true, true, Some(at), now).is_none(), "{v:?}");
        }
    }

    /// The CI case (2ca529010): the owner's link to bravo was open, Dialing,
    /// keyless, 106 ms before its proof. access-sync waits for it, and for a
    /// daemon link Up before its key; not for a proven one, a dead one, a
    /// browser's keyless link, or one past its proof window.
    #[test]
    fn an_open_unproven_link_is_waited_for_within_its_proof_window() {
        let at = Instant::now();
        let now = at + Duration::from_millis(100);
        let end = at + crate::conn::PROOF_IN_FLIGHT;
        assert_eq!(crate::conn::proving_until(true, Liveness::Dialing, true, false, Some(at), now), Some(end), "open, Dialing, no key");
        assert_eq!(crate::conn::proving_until(true, Liveness::Proving, false, false, Some(at), now), Some(end), "Proving");
        assert_eq!(crate::conn::proving_until(true, Liveness::Up { rtt_ms: 3 }, true, false, Some(at), now), Some(end), "a daemon Up before its key");
        assert_eq!(crate::conn::proving_until(true, Liveness::Up { rtt_ms: 3 }, true, true, Some(at), now), None, "proven: asked at once");
        assert_eq!(crate::conn::proving_until(true, Liveness::Up { rtt_ms: 3 }, false, false, Some(at), now), None, "a browser proves no key");
        assert_eq!(crate::conn::proving_until(false, Liveness::Dialing, true, false, Some(at), now), None, "no live transport: redialled");
        assert_eq!(crate::conn::proving_until(true, Liveness::Down, true, false, Some(at), now), None, "Down");
        assert_eq!(crate::conn::proving_until(true, Liveness::Dialing, true, false, Some(at), end), None, "past its proof window");
        assert_eq!(crate::conn::proving_until(true, Liveness::Dialing, true, false, None, now), None, "never established");
    }

    /// A link proving when the sync is asked is waited for: confirmed when its
    /// proof lands and its fingerprint matches (before or after), lost when it
    /// proves only past its window, dropped when it ends without a key.
    #[tokio::test]
    async fn a_proving_link_is_pending_until_its_proof() {
        let (sock, _peer) = crate::control::ControlStream::pair().await.unwrap();
        let req = Req { kind: crate::control::ReqKind::AccessSync, sock };
        let now = Instant::now();
        let later = now + Duration::from_secs(20);
        let mut w = AccessSyncWaiter {
            req,
            pending: Default::default(),
            confirmed: Vec::new(),
            lost: Vec::new(),
            closed: 0,
            proving: [("pb".to_string(), later), ("pc".to_string(), later), ("pd".to_string(), later), ("pe".to_string(), now + Duration::from_millis(10))].into(),
            covered_early: Default::default(),
        };
        w.note_proofs(now, |_| None, |_| true);
        assert!(!w.done(), "still proving: the reply waits");
        // pc's fingerprint matched before its key landed.
        w.note_covered("pc");
        w.note_proofs(now + Duration::from_millis(20), |p| match p { "pb" => Some([2; 32]), "pc" => Some([3; 32]), "pe" => Some([5; 32]), _ => None }, |p| p != "pd");
        assert_eq!(w.confirmed, vec![[3; 32]], "proven, its fingerprint already matched");
        assert_eq!(w.lost, vec![[5; 32]], "proven only past its window");
        assert_eq!(w.pending.get("pb"), Some(&[2; 32]), "proven: waited on as any told link");
        assert!(w.proving.is_empty(), "pd ended without a key: dropped");
        w.note_covered("pb");
        assert_eq!(w.confirmed, vec![[3; 32], [2; 32]]);
        assert!(w.done());
    }
}

/// and the channels, secrets and peers it ended.
pub(super) struct Revocation {
    pub(super) revocation_snap: Option<(String, String)>,
    pub(super) revocation_sweep_now: bool,
    pub(super) expired_unrouted: HashSet<String>,
    pub(super) revoked_secrets: HashSet<String>,
    pub(super) forgotten_channels: HashSet<String>,
    pub(super) unrecognized_pids: HashSet<String>,
    pub(super) revocation_waiters: Vec<Req>,
    pub(super) access_sync_waiters: Vec<AccessSyncWaiter>,
    pub(super) revocation_reads: Arc<dyn crate::recv::ports::RevocationReads>,
}

/// The store lanes and the reads in flight on them (held_reads.rs): the
/// events and requests that wait for a read, and the answers that wait for
/// earlier reads to be handled.
pub(super) struct StoreReads {
    pub(super) store_lane: StoreLane,
    pub(super) recv_lane: StoreLane,
    /// The writes that decide who a link is and whether it may stay:
    /// identity proofs (`identity-expose`), the owner's access changes
    /// (`AccessSync`: cuts and freezes) and rosters (a removal revokes). A
    /// link is usable by its key only once its proof is applied, and a cut
    /// must reach a link proven after it, so none of these waits behind the
    /// access-gossip and LAN work the store lane carries (a backlog there
    /// held key-joined links keyless for five minutes after a reconnect).
    /// In order among themselves: a cut queued after a proof is applied
    /// after it, and closes that link.
    pub(super) priority_lane: StoreLane,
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
    /// The store view warm-link requests are served against on the pass
    /// they arrive: read from the loop's facts, at their generation.
    pub(super) ctl_view: Option<(u64, Arc<crate::conn::StoreView>)>,
    pub(super) read_losses: held_reads::ReadLosses,
    pub(super) lane_watch: held_reads::LaneWatch,
    /// Watches the priority lane's running job (reports only).
    pub(super) priority_watch: held_reads::WriteLaneWatch,
    /// Watches the store lane's running job (reports only): a job that does
    /// not come back names itself, with what waits behind it.
    pub(super) store_watch: held_reads::WriteLaneWatch,
    pub(super) access_cache: crate::access_store::SharedAccessStore,
    pub(super) gossip_rate: HashMap<String, (Instant, u32)>,
    /// Replies each link is owed: one per gossip message sent to it.
    pub(super) gossip_owed: HashMap<String, u32>,
    /// The unasked fingerprint last sent to each link since it last spoke.
    pub(super) gossip_sent_fp: HashMap<String, tunlion_objects::Hash>,
    /// The last gossip fingerprint each link sent: a changed one is new state.
    pub(super) gossip_last_fp: HashMap<String, tunlion_objects::Hash>,
    pub(super) safety_probe_rate: HashMap<String, (Instant, u32)>,
    pub(super) denied_history_rate: HashMap<[u8; 32], Instant>,
    pub(super) authkey_admitter: std::sync::Arc<std::sync::Mutex<crate::authkey_access::AdmitterState>>,
    pub(super) authkey_channels: std::collections::BTreeSet<String>,
    pub(super) mesh_root_channel: Option<String>,
    pub(super) ephemeral_last_seen: std::collections::BTreeMap<[u8; 32], u64>,
    /// When this loop started watching for ephemeral key-joined devices: at
    /// start, and again on waking from sleep or while signaling is down.
    pub(super) ephemeral_watch_start: u64,
    /// The wall time of the last watch tick, to tell a wake from sleep.
    pub(super) ephemeral_watch_tick: Option<u64>,
    /// Whether the last watch tick had no live, proved link: links regained
    /// restart the watch.
    pub(super) ephemeral_linkless: bool,
    /// The second `note_link_attempts` last ran.
    pub(super) ephemeral_attempt_tick: u64,
    pub(super) authkey_rate: HashMap<String, (Instant, u32)>,
    /// Access-channel presences (by uid) whose link was ended for lost
    /// membership: not adopted again until the backoff passes.
    pub(super) mesh_backoff: HashMap<String, (Instant, u32)>,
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

/// A verified peer's advertised prefixes (from its signed announce) and the
/// set installed for them now.
#[cfg(feature = "mesh")]
pub(super) struct RouteClaim {
    /// The advertiser's device key (its announce key).
    pub(super) via: [u8; 32],
    /// Its name, for what the person reads.
    pub(super) who: String,
    pub(super) advertised: Vec<String>,
    pub(super) transport: Arc<dyn filament_transport::net::Transport>,
    /// The last decision: what is installed, and what was refused and why.
    pub(super) last: crate::mesh::RouteAcceptance,
}

/// The inputs a route decision depends on besides the claim itself: the
/// access store's revision, this device's own networks, and the half-minute
/// (a grant's end passes without a new revision).
#[cfg(feature = "mesh")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RouteBasis {
    pub(super) revision: u64,
    pub(super) connected: Vec<tunlion_access::Prefix>,
    pub(super) epoch: u64,
}

/// The L3 overlay: the tunnel, the announces seen, and its status.
pub(super) struct MeshState {
    pub(super) l3: Option<Arc<dyn MeshTunnel>>,
    #[cfg(feature = "mesh")]
    pub(super) l3_seen: HashMap<String, Announce>,
    #[cfg(feature = "mesh")]
    pub(super) l3_verified: HashMap<String, [u8; 32]>,
    /// The transport generation each verified peer's routes are bound to.
    /// A new Up generation rebinds; cleanup for any other generation is inert.
    #[cfg(feature = "mesh")]
    pub(super) l3_bound: HashMap<String, u64>,
    /// Which link each device's host route rides (`recv::l3_route`).
    #[cfg(feature = "mesh")]
    pub(super) l3_route: crate::recv::l3_route::RouteState,
    /// The announce sequence last judged again for a peer that was no member
    /// when it announced (`l3_rejudge`).
    #[cfg(feature = "mesh")]
    pub(super) l3_rejudged: HashMap<String, u64>,
    /// Each verified peer's advertised prefixes and what was installed for
    /// them, judged again whenever the grants or this device's own networks
    /// change (`l3_route_rejudge`).
    #[cfg(feature = "mesh")]
    pub(super) l3_claims: HashMap<String, RouteClaim>,
    /// What the claims were last judged against.
    #[cfg(feature = "mesh")]
    pub(super) l3_route_basis: Option<RouteBasis>,
    #[cfg(feature = "mesh")]
    pub(super) l3_status: L3Status,
    /// The last ready status, so a repaired endpoint restores its mode and
    /// native IPv4 address problem instead of staying down after a loss.
    #[cfg(feature = "mesh")]
    pub(super) l3_last_ready: Option<L3Status>,
    pub(super) l3_status_json: Value,
    #[cfg(feature = "mesh")]
    pub(super) last_l3_tick: Instant,
    #[cfg(feature = "mesh")]
    pub(super) l3_state_job: Option<tokio::task::JoinHandle<()>>,
    pub(super) last_expose_tick: Instant,
    /// The WireGuard key exchange, both roles (`wg_exchange`).
    pub(super) wg: crate::wg_exchange::Exchange<quinn::Connection>,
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
    /// The owner-ask push in flight (`spawn_owner_ask_push`).
    pub(super) owner_ask_push: Option<tokio::task::JoinHandle<()>>,
    /// The last inbound owner-ask frame's job (`spawn_owner_ask_frame`); the
    /// next one waits for it, so the frames are taken in order.
    pub(super) owner_ask_frames: Option<tokio::task::JoinHandle<()>>,
    pub(super) stuck_while_connecting: u32,
    pub(super) wedge_hint_shown: bool,
    pub(super) last_devices_scan: Instant,
    pub(super) last_mount_check: Instant,
    pub(super) last_warm_hold_tick: Instant,
    pub(super) last_watchdog: Instant,
    pub(super) last_link_health: Instant,
    pub(super) last_liveness_observe: Instant,
    pub(super) last_sweep: Instant,
    pub(super) sweep_job: Option<tokio::task::JoinHandle<usize>>,
    pub(super) lan_state_job: Option<tokio::task::JoinHandle<()>>,
    pub(super) lan_round_planning: Option<Instant>,
    /// When the arm gate's last read was queued (or came back): the next one
    /// waits out `ARM_GATE_EVERY`. `None` before the first.
    pub(super) arm_gate_read: Option<Instant>,
    /// When the loop's store facts were last queued for a refresh (or came
    /// back): the next refresh waits out `FACTS_EVERY`.
    pub(super) facts_read: Option<Instant>,
    pub(super) lan_beacon_planning: HashMap<String, Instant>,
    pub(super) last_renewal_check: Instant,
    pub(super) last_route_reconcile: Instant,
    pub(super) last_wg_check: Instant,
    pub(super) last_gossip: Instant,
    pub(super) gossip_cursor: usize,
    /// The transport each link was last sent a fingerprint hello on: one
    /// hello per link instance, decided in one place (`link_sync`).
    pub(super) hello_sent: std::collections::HashMap<String, (u64, u64)>,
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
    /// The store facts this loop reads (recv/store/loop_facts.rs).
    pub(super) loop_facts: Arc<crate::recv::store::loop_facts::LoopFacts>,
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
        // The verdict is produced before answering requests, even if the
        // control socket is busy and no application messages arrive. A
        // redial intent acts at once (revalidated there), not at the next
        // warm-hold scan.
        let intents = self.conn.observe_heartbeats();
        crate::test_hooks::latmark("exec loop-heartbeats");
        self.conn.verdict_board.publish(self.conn.link_verdicts());
        if let Some(l3) = self.mesh.l3.as_ref() {
            l3.note_link_verdicts(self.conn.link_verdicts());
        }
        for intent in &intents {
            if self.conn.heartbeat_redial_is_current(intent) {
                self.log.debug(&format!(
                    "heartbeat: link {} needs a redial",
                    intent.pid()
                ));
            }
        }
        // A verdict changed: the device whose route rode that link is
        // routed again by the one decision (recv/l3_route.rs).
        crate::test_hooks::latmark("exec loop-verdicts");
        self.l3_routes().await;
        crate::test_hooks::latmark("exec loop-routes");
        let retired_any = !intents.is_empty();
        for intent in intents {
            // Pending-switch pids are owned by the prober tick's finish
            // step later this pass (rollback to the held relay or release
            // on proof): acting the redial intent here would drop the
            // adopted link out from under that decision.
            if self.conn.switch_pending(intent.pid()) {
                continue;
            }
            self.conn.act_on_redial(&intent).await;
        }
        // A member with no pairing has no binding to redial on, so the redial
        // above leaves its return to presence. Dial the ones that now hold no
        // link here, through the one function the registry and warm tick use.
        if retired_any {
            super::dial_unlinked_members(
                &mut self.conn,
                &self.reads.authkey_channels,
                &self.reads.mesh_root_channel,
                &self.reads.mesh_backoff,
                self.log.as_ref(),
            )
            .await?;
        }
        let ev = match woke {
            Woke::Ctl(req) => {
                crate::test_hooks::latmark("exec loop-ctl");
                self.ctl_request(req).await;
                None
            }
            Woke::Event(ev) => ev,
        };
        let (ev, ready_view) = self.admit_event(ev, from_ready, ready_view);
        self.facts_refresh();
        self.store_lane().await?;
        #[cfg(feature = "fleet")]
        self.retry_owed_sibling_records();
        self.l3_routes().await;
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
        let step = self.handle(ev, event_source, ready_view).await;
        self.l3_routes().await;
        step
    }

    /// Route each bound device over `link_manager::route_link`'s answer, when a
    /// verdict, a link or a binding changed (`recv::l3_route::derive`).
    async fn l3_routes(&mut self) {
        #[cfg(feature = "mesh")]
        if let Some(m) = self.mesh.l3.as_ref() {
            crate::recv::l3_route::derive(
                &self.conn,
                m.as_ref(),
                &self.mesh.l3_verified,
                &mut self.mesh.l3_route,
                self.log.as_ref(),
            )
            .await;
        }
    }

    /// A superseded daemon link nothing rides any more is retired, and its
    /// per-link state goes with it, as at the proof that superseded it
    /// (`fleet_link::retire_quiet_superseded`).
    async fn retire_quiet_superseded(&mut self) {
        if self.conn.resil.superseded.is_empty() {
            return;
        }
        let ridden = crate::recv::dispatch::ridden_links(&self.l2_muxes).await;
        for old in crate::recv::dispatch::retire_quiet_superseded(&mut self.conn, &ridden) {
            crate::recv::dispatch::forget_dropped_fleet_link(
                &old,
                &mut self.fleet.fleet_pending,
                &mut self.fleet.fleet_verified,
                &mut self.fleet.fleet_standing,
                &mut self.fleet.fleet_deferred_offers,
                &mut self.fleet.fleet_unlisted_hellos,
                None::<&mut HashMap<String, ()>>,
                None::<&mut HashMap<String, ()>>,
            );
            #[cfg(feature = "mesh")]
            if let Some(m) = self.mesh.l3.as_ref() {
                m.end_link_pump(&old).await;
            }
            self.sync_tasks.cancel_sync_for_pid(&old, self.log.as_ref()).await;
        }
    }

    /// The periodic upkeep, in its order (phases/upkeep.rs).
    async fn upkeep(&mut self) -> Result<()> {
        self.link_health().await;
        self.retire_quiet_superseded().await;
        self.liveness().await;
        self.sweep().await;
        self.wg_reconcile().await;
        self.route_reconcile().await;
        self.cert_renewal().await;
        self.note_link_attempts();
        self.link_sync();
        // A refusal a proven link from the same device superseded is gone
        // (conn::refusal_is_current).
        self.conn.drop_superseded_refusals();
        self.regreet_enrolled().await;
        self.object_gossip();
        self.mount_health().await;
        self.lan_dial().await;
        self.warm_hold().await;
        self.owed_fleet_arms().await;
        self.devices_scan();
        self.reap();
        self.direct_fallback().await?;
        self.l3_tick().await;
        self.expose_reload().await;
        self.state_ping();
        self.owner_ask_push();
        Ok(())
    }
}

/// Answer the `access-sync` requests that have nothing left to wait for: every
/// link told has answered or is gone.
pub(super) fn answer_finished_access_syncs(
    waiters: &mut Vec<AccessSyncWaiter>,
    conn: &crate::conn::Conn,
) {
    let now = Instant::now();
    for w in waiters.iter_mut() {
        w.note_proofs(
            now,
            |pid| {
                conn.link_liveness(pid)
                    .answering()
                    .then(|| conn.links.get(pid).and_then(crate::access_gate::peer_device_key))
                    .flatten()
            },
            |pid| crate::conn::access_sync_proving_until(conn, pid, now).is_some(),
        );
        w.note_verdicts(|pid| conn.link_liveness(pid));
    }
    let (done, waiting): (Vec<_>, Vec<_>) = std::mem::take(waiters).into_iter().partition(AccessSyncWaiter::done);
    *waiters = waiting;
    for w in done {
        let body = w.reply_json();
        tokio::spawn(async move { w.req.reply(&body).await });
    }
}

#[cfg(test)]
mod access_sync_waiter_tests {
    use super::*;
    use filament_proto::link_liveness::Liveness;

    /// A partitioned member's link goes Down by the verdict: the wait for it
    /// ends (the member learns on reconnect) instead of lasting until the
    /// transport is torn down. Up and Suspect links are still waited on.
    /// A member whose daemon stopped is redialled (Dialing, no transport): it
    /// cannot answer, so the wait for it ends (fuzz: grant with the member
    /// offline timed out).
    #[tokio::test]
    async fn a_dialing_link_ends_its_wait() {
        let (sock, _peer) = crate::control::ControlStream::pair().await.unwrap();
        let a = [1u8; 32];
        let pending = [("pa".to_string(), a)].into_iter().collect();
        let mut w = AccessSyncWaiter {
            proving: Default::default(),
            covered_early: Default::default(),
            req: Req { kind: crate::control::ReqKind::AccessSync, sock },
            pending,
            confirmed: Vec::new(),
            lost: Vec::new(),
            closed: 0,
        };
        w.note_verdicts(|_| Liveness::Dialing);
        assert!(w.done());
        assert_eq!(w.lost, vec![a]);
    }

    #[tokio::test]
    async fn a_link_the_verdict_holds_down_ends_its_wait() {
        let (sock, _peer) = crate::control::ControlStream::pair().await.unwrap();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let pending = [("pa".to_string(), a), ("pb".to_string(), b)].into_iter().collect();
        let mut w = AccessSyncWaiter {
            proving: Default::default(),
            covered_early: Default::default(),
            req: Req { kind: crate::control::ReqKind::AccessSync, sock },
            pending,
            confirmed: Vec::new(),
            lost: Vec::new(),
            closed: 0,
        };
        w.note_verdicts(|_| Liveness::Up { rtt_ms: 3 });
        assert!(!w.done(), "live links are waited on");
        w.note_verdicts(|p| if p == "pb" { Liveness::Proving } else { Liveness::Up { rtt_ms: 3 } });
        assert!(!w.done(), "a Proving link holds a transport: still waited on");
        w.note_verdicts(|p| if p == "pb" { Liveness::Down } else { Liveness::Suspect });
        assert!(!w.done(), "a Suspect link is still usable: still waited on");
        assert_eq!(w.lost, vec![b], "the Down link ends its wait: told on reconnect");
        w.note_covered("pa");
        assert!(w.done());
    }

    /// A membership change is confirmed by the members' answers or ended by
    /// their links' death, nothing else: a link that dies before answering is
    /// reported lost (not told), one that answered is confirmed, and the
    /// request is not finished while a live link has not answered.
    #[tokio::test]
    async fn a_link_that_dies_before_it_answers_is_not_told() {
        let (sock, _peer) = crate::control::ControlStream::pair().await.unwrap();
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let pending = [("pa".to_string(), a), ("pb".to_string(), b), ("pc".to_string(), c)].into_iter().collect();
        let mut w = AccessSyncWaiter {
            proving: Default::default(),
            covered_early: Default::default(),
            req: Req { kind: crate::control::ReqKind::AccessSync, sock },
            pending,
            confirmed: Vec::new(),
            lost: Vec::new(),
            closed: 0,
        };
        w.note_covered("pa");
        // pb's link is Down (or gone); pc's is Suspect: silent, still usable.
        w.note_verdicts(|p| if p == "pb" { Liveness::Down } else { Liveness::Suspect });
        assert!(!w.done(), "a live link that has not answered is still waited on");
        assert_eq!(w.confirmed, vec![a]);
        assert_eq!(w.lost, vec![b]);
        w.note_covered("pc");
        assert!(w.done());
        let body = w.reply_json();
        assert_eq!(body["confirmed"], serde_json::json!([hex::encode(a), hex::encode(c)]));
        assert_eq!(body["lost"], serde_json::json!([hex::encode(b)]));
    }
}
