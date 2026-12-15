//! Receive-transfer and consent state for one dispatch.

use super::*;

/// The ChannelReady a link holds while its proven identity challenge is out,
/// keyed by pid: the held transport and the deadline.
pub type ProvenHolds = Arc<Mutex<HashMap<String, (Arc<dyn Transport>, Instant)>>>;

/// After a DirectReady issued the proven challenge: does the link's
/// ChannelReady wait for the answer or the deadline? Only when the identity
/// port registered a hold. Every release (the answer, the deadline) releases
/// a hold that exists, so with none the ChannelReady must go out now, or the
/// link never becomes ready: no fleet hello, no overlay announce.
pub fn proven_hold_registered(holds: &ProvenHolds, pid: &str) -> bool {
    holds.lock().unwrap_or_else(|e| e.into_inner()).contains_key(pid)
}

/// The links whose ChannelReady a DirectReady WITHHOLDS for the proven
/// challenge. Only that site withholds: a challenge issued at ChannelReady or
/// at pair-proof registers a hold too, but its link is already ready.
pub type WithheldReady = Arc<Mutex<std::collections::HashSet<String>>>;

/// Settle `pid`'s proven challenge (the peer says it has no identity): drop
/// the hold, and hand back the ChannelReady only if a DirectReady withheld it,
/// for the caller to emit. Dropping a withheld one left the link never ready;
/// re-emitting one that was never withheld re-runs ChannelReady, which issues
/// the challenge again, which the peer answers the same way: a loop.
pub fn settle_proven_hold(holds: &ProvenHolds, withheld: &WithheldReady, pid: &str) -> Option<Arc<dyn Transport>> {
    let held = holds.lock().unwrap_or_else(|e| e.into_inner()).remove(pid).map(|(t, _)| t);
    if withheld.lock().unwrap_or_else(|e| e.into_inner()).remove(pid) {
        held
    } else {
        None
    }
}

/// The device a link proved is cut: its proven hold ends with nothing
/// released, now or at the deadline (the link is being retired).
pub fn drop_cut_hold(holds: &ProvenHolds, withheld: &WithheldReady, pid: &str) {
    holds.lock().unwrap_or_else(|e| e.into_inner()).remove(pid);
    withheld.lock().unwrap_or_else(|e| e.into_inner()).remove(pid);
}

/// The proven-challenge deadline passed: release a ChannelReady a DirectReady
/// withheld (and drop its hold). False when nothing is withheld any more: the
/// answer or the proof released it already.
pub fn release_withheld_at_deadline(holds: &ProvenHolds, withheld: &WithheldReady, pid: &str) -> bool {
    if withheld.lock().unwrap_or_else(|e| e.into_inner()).remove(pid) {
        holds.lock().unwrap_or_else(|e| e.into_inner()).remove(pid);
        true
    } else {
        false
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
    /// Last explicit close sent for a data chunk on an unregistered sid,
    /// throttling the surfacing to one per (pid, sid) per few seconds:
    /// a sender streaming into the void learns of it promptly (its stall
    /// ladder resumes) instead of every chunk vanishing silently.
    pub unknown_sid_last_close: HashMap<(String, u32), Instant>,
    /// Links at verdict Suspect/Down as of the last stall-watch tick
    /// (edge latch for the sender-side proposal emission).
    pub verdict_bad: std::collections::HashSet<String>,
    pub verify_fails: HashMap<String, u32>,
    pub completed: usize,
    pub ever_received: bool,
    pub pending: std::collections::VecDeque<(String, DeferredControl)>,
    pub pending_proven: Arc<Mutex<HashMap<String, (Arc<dyn Transport>, Instant)>>>,
    /// See [`WithheldReady`].
    pub ready_withheld: WithheldReady,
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
    pub(super) fn completing_id(&mut self, id: &str) -> Option<&mut CompletionInFlight> {
        self.completing.values_mut().find(|c| c.id == id)
    }
}
