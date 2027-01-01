//! Transfers that finished, stalled transfers, and the upgrade prober.

use super::*;

impl RecvLoop<'_> {
    /// Streams that completed, and the senders done with (budget phase
    /// `completion-sweep`).
    pub(in crate::recv::dispatch) async fn completion_sweep(&mut self) -> Result<()> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref mut loop_budget,
            run: RunArgs {
                ref mut dir,
                keep_open,
                daemon,
                ref output,
                ref report,
                to_stdout,
                ..
            },
            reads: StoreReads {
                ref recv_lane,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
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
        Ok(())
    }

    /// Transfers that stalled (budget phase `stall-watch`).
    pub(in crate::recv::dispatch) async fn stall_watch(&mut self) {
        let RecvLoop {
            run: RunArgs {
                daemon,
                ..
            },
            ref mut conn,
            ref mut st,
            ref tx,
            ref mut loop_budget,
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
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
                    // The verdict: a link whose transport ended is repaired as a
                    // stall; a peer that answers is stalled; one that is silent
                    // is not ours to repair (the registry decides it).
                    if conn.link_ended(&pid) || conn.link_answers(&pid) {
                        let _ = tx.send(Ev::TransferStalled(pid, idle));
                    } else {
                        conn.note_progress(&pid);
                    }
                }
            }
            // A daemon's inbound transfer whose link was retired (a Down
            // verdict, a stuck ladder) with no link in its place: nothing
            // above reads a link that is gone, so its partial sat in memory
            // until something else happened to end it. Park it now, for the
            // resume the sender offers on the next link. The handler only
            // parks for a peer with an inbound transfer, so a repeat finds
            // nothing left to do. Not a one-shot receive: its streams in
            // flight are what keeps it from exiting "done" mid-reconnect, and
            // its peer-left and rejoin window park them.
            let orphaned: std::collections::BTreeSet<String> = st
                .by_sid
                .keys()
                .map(|(p, _)| p.clone())
                .filter(|p| daemon && !conn.links.contains_key(p))
                .collect();
            for pid in orphaned {
                let _ = tx.send(Ev::TransferStalled(pid, 0));
            }
            // Sender-side proposal edges (two-party agreement): a link this
            // daemon SENDS on (live warm session, no inbound transfer) whose
            // verdict enters Suspect/Down proposes the switch via the ladder
            // in the stall handler; the receiver parks and answers. Trigger
            // is the verdict edge itself, no local timer.
            for pid in conn.links.keys().cloned().collect::<Vec<String>>() {
                let bad = matches!(
                    conn.link_liveness(&pid),
                    crate::link_manager::liveness::Liveness::Suspect
                        | crate::link_manager::liveness::Liveness::Down
                );
                if bad && !st.verdict_bad.contains(&pid) {
                    st.verdict_bad.insert(pid.clone());
                    let inbound = st.by_sid.keys().any(|(p, _)| *p == pid);
                    if !inbound && crate::l2::warm_send::has_live_session(&pid) {
                        let _ = tx.send(Ev::TransferStalled(pid, 0));
                    }
                } else if !bad {
                    st.verdict_bad.remove(&pid);
                }
            }
        }
    }

    /// The transport upgrade prober (budget phase `upgrade-prober`).
    pub(in crate::recv::dispatch) async fn upgrade_prober(&mut self) {
        let RecvLoop {
            ref mut conn,
            ref mut loop_budget,
            mesh: MeshState { ref l3, .. },
            ..
        } = *self;
        let conn = &mut **conn;
        // P5 (GAP-6): relay->direct upgrade prober (receive side). The `up` daemon
        // acceptor is the canonical long-lived session, so the prober defaults ON
        // here. Probe for a direct path while serving on relay; verify-before-
        // upgrade cuts over only on a confirmed-stable direct standby.
        loop_budget.enter("upgrade-prober");
        if conn.tick_upgrade_prober().await {
            if let Some(m) = l3.as_ref() {
                m.check_overlay();
                // A new network: the exit routes are read back and tunlion's
                // own sockets move to the new physical interface now.
                m.reconcile_routes().await;
            }
        }
    }
}
