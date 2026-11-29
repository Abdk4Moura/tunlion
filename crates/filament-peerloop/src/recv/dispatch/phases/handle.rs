//! The handler: one event, against the store read it waited for.

use super::*;

impl RecvLoop<'_> {
    /// The event's handler, against the store read it waited for: the view is
    /// set for the handler only and dropped right after it (budget phase
    /// `handler`).
    pub(in crate::recv::dispatch) async fn handle(
        &mut self,
        ev: Ev,
        event_source: Option<net::SourceId>,
        mut ready_view: Option<Arc<crate::conn::StoreView>>,
    ) -> Result<Step> {
        // The store read this event waited for (held_reads.rs), for its
        // handler only: the scope ends right after it (or with the pass, on
        // any way out of it), before anything else reads the store.
        let store_scope = self.conn.scope_store_view(ready_view.take());
        self.loop_budget.enter("handler");
        let step = match ev {
            // A sid left a channel we watch: forget it from the roster so
            // warm-hold never dials a departed instance (see on_known_peer_left).
            Ev::KnownPeerLeft(v) => {
                self.on_known_peer_left(v);
                Step::Proceed
            }
            // A warm-reuse open found this held link black-holing new streams
            // (zombie: alive at QUIC, dead for data). Drop it so the proactive
            // re-connect forms a fresh, healthy held link and warm-reuse goes
            // back to instant. Live DATA links are untouched (each ssh/pty op
            // rides its own stream; the dropped link had no working stream).
            Ev::DropLink(pid) => {
                self.on_drop_link(pid).await;
                Step::Proceed
            }
            Ev::PairMatched(v) => {
                self.on_pair_matched(v).await;
                Step::Proceed
            }
            // C30: server confirmed our session digest. Phase 2: reconcile
            // the roster it carries, missed peer-joined/left self-correct.
            // A digest's re-adoption, handed back with the store read it
            // waited for (held_reads.rs); the prune was applied with it. Only
            // the loop makes one: a digest from the server never has a view.
            Ev::Synced(v) if self.conn.store_view().is_some() => {
                self.on_synced_with_read(v).await?;
                Step::Proceed
            }
            Ev::Synced(v) => {
                self.on_synced(v).await?;
                Step::Proceed
            }
            // C29: a code minted in-session (`pair` typed into up).
            Ev::PairCode(v) => {
                self.on_pair_code(v);
                Step::Proceed
            }
            Ev::PairUsed(_) => {
                self.on_pair_used();
                Step::Proceed
            }
            Ev::PairError(v) => {
                self.on_pair_error(v)?;
                Step::Proceed
            }
            Ev::Welcome(v) => {
                self.on_welcome(v).await?;
                Step::Proceed
            }
            Ev::KnownPeer(v) => self.on_known_peer(v).await?,
            Ev::PeerJoined(v) => {
                self.on_peer_joined(v).await?;
                Step::Proceed
            }
            Ev::Signal(v) => self.on_signal(v).await?,
            // rung-1: authenticated direct-QUIC won the race, adopt as a
            // pre-trusted Link, then funnel into the normal ChannelReady handler.
            Ev::Lan(e) => {
                self.on_lan(e).await;
                Step::Proceed
            }
            Ev::DirectReady(pid, t, route) => self.on_direct_ready(pid, t, route).await?,
            Ev::DirectWorkersReady(pid, workers, primary_source) => {
                self.on_direct_workers_ready(pid, workers, primary_source);
                Step::Proceed
            }
            // P5 (GAP-6): relay->direct upgrade standby connected (receiver side).
            // Stash + VERIFY rather than adopt, see the send-loop twin.
            Ev::DirectUpgradeReady(pid, t, route) => {
                self.on_direct_upgrade_ready(pid, t, route);
                Step::Proceed
            }
            Ev::ChannelReady(pid, t) => {
                self.on_channel_ready(pid, t, event_source).await?;
                Step::Proceed
            }
            Ev::Control(pid, v) => self.on_control(pid, v, event_source).await?,
            Ev::MaybeComplete(pid, sid) => self.on_maybe_complete(pid, sid).await?,
            Ev::Chunk(pid, sid, offset, data) => self.on_chunk(pid, sid, offset, data).await?,
            Ev::StdinLine(line) => self.on_stdin_line(line).await?,
            Ev::Interrupted => {
                self.on_interrupted().await;
                Step::Proceed
            }
            // P0 (GAP-1): the inbound transfer stalled (zero bytes, link alive).
            // The receiver participates in the SYMMETRIC direct-QUIC repair: it
            // re-arms its own direct dial so the fresh authenticated connection
            // can form. The `.part` stays on disk; the sender re-offers
            // resume:true on the new transport, so the file continues from its
            // saved offset (no restart-from-zero). For a WebRTC link the repair
            // is the impolite-side ICE-restart inside correct_stall.
            Ev::TransferStalled(pid, idle_ms) => {
                self.on_transfer_stalled(pid, idle_ms).await;
                Step::Proceed
            }
            // Losing the sender is only an ERROR when nothing completed,
            // after a successful transfer it's just closure (the quiet-exit
            // prints the same `done (N files).` the peer-left path would).
            Ev::Stuck(pid, generation) => {
                self.on_stuck(pid, generation).await?;
                Step::Proceed
            }
            // RetryLink: the stuck-link ladder's scheduled retry came due (the
            // backoff runs on a timer task, never on this loop). Its exhausted
            // outcome is the same as a lost link's, so it shares the handling.
            ev @ (Ev::GraceExpired(..) | Ev::RetryLink(..)) => {
                self.on_grace_or_retry(ev).await?;
                Step::Proceed
            }
            Ev::PcState(pid, s) => {
                self.on_pc_state(pid, s).await;
                Step::Proceed
            }
            Ev::PeerLeft(v) => self.on_peer_left(v).await?,
            _ => Step::Proceed,
        };
        drop(store_scope);
        Ok(step)
    }
}
