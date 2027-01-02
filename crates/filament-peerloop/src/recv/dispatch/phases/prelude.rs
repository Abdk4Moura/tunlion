//! The top of a pass: the work every pass does before it waits, the wait
//! for the next event or control request, and the event's admission.

use super::*;

impl RecvLoop<'_> {
    /// The work every pass does before it waits: earlier reads' answers, the
    /// builds and reaped tasks, the live shell posture and the one-shot exits
    /// (budget phase `prelude`).
    pub(in crate::recv::dispatch) async fn prelude(&mut self) -> Result<()> {
        let RecvLoop {
            ref log,
            ref mut ports,
            ref mut cleanup,
            ref mut conn,
            ref mut st,
            ref mut sio,
            ref sync_tasks,
            ref writer_tasks,
            ref mut loop_budget,
            mesh: MeshState { ref l3, .. },
            run: RunArgs {
                ref mut dir,
                keep_open,
                timeout,
                daemon,
                ref fleet_trace,
                ref report,
                receive_started,
                ..
            },
            claim: CodeClaim {
                ref mut sender_cancelled,
                code_claimed,
                ref mut session_parts,
                ..
            },
            reads: StoreReads {
                ref mut revocation_answers,
                ref mut held,
                ref mut ctl_reads,
                ref warm_in_flight,
                ref warm_ready,
                ..
            },
            ticks: Ticks {
                ref mut last_watchdog,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // Real-loop latency gate: a test-only line per iteration, so the worker
        // gate can measure the maximum gap between iterations. No call in a
        // production build (test_hooks::loop_beat is empty there).
        test_hooks::loop_beat();
        loop_budget.finish(log.as_ref());
        loop_budget.enter("prelude");
        // A revocation-sync answer goes only once every event and request
        // decided on a read from before its scan has been handled: from here
        // on, nothing is decided on the store as it was before the write.
        let oldest_read = [
            held.oldest_read(),
            ctl_reads.oldest_read(),
            warm_in_flight.inflight_seq(),
            warm_ready.as_ref().map(|(seq, ..)| *seq),
        ]
        .into_iter()
        .flatten()
        .min();
        for (req, reply) in revocation_answers.release(oldest_read) {
            req.reply(&reply).await;
        }
        conn.pump_builds();
        sync_tasks.reap_sync_tasks(log.as_ref()).await;
        // Reap completed blocking writers every iteration: the handles are
        // owned until their write lands, but a long-lived daemon must not keep
        // one per chunk for its whole life.
        writer_tasks.reap(log.as_ref()).await;
        // systemd liveness watchdog: ping on a throttle (well under WatchdogSec).
        // If this loop WEDGES on an await, the pings stop and systemd restarts us
        // - the backstop for the stall that also freezes the reconnect code.
        if daemon && last_watchdog.elapsed() >= Duration::from_secs(5) {
            ports.daemon.sdnotify_watchdog();
            *last_watchdog = Instant::now();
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
        // A sender cut at bind (frozen or removed here) is a refusal of
        // everything it would have offered: recorded so the exit below ends
        // the receive with it, instead of waiting for a sender that was told
        // no and left.
        // Its offers that were waiting on the link are gone with it.
        for (pid, shown, why) in std::mem::take(&mut conn.version_refusals) {
            st.recv_pending_offers.remove(&pid);
            if !daemon {
                note_version_refusal(&report, &shown, why);
            }
        }
        super::super::handlers::control_fleet::say_key_refusals(
            log.as_ref(),
            daemon,
            fleet_trace.as_deref(),
            conn,
            ports.store.as_ref(),
        );
        for (pid, sender) in std::mem::take(&mut conn.cut_senders) {
            st.recv_pending_offers.remove(&pid);
            if !daemon {
                let msg = cut_sender_refusal(&sender);
                report.note_refused(&sender, 0, "device-revoked", &msg, crate::recv::report::RefusalClass::Denied);
            }
        }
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
            if cleanup.watchdog.take_wake() {
                if let Some(m) = l3.as_ref() {
                    m.check_overlay();
                    // Sleep and wake: the exit routes and the physical
                    // interface tunlion's own sockets are bound to, now.
                    m.reconcile_routes().await;
                }
            }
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
        Ok(())
    }

    /// Wait for the next event, a control request, or the tick: a held event
    /// its store read handed back goes first, with that read.
    pub(in crate::recv::dispatch) async fn wait(
        &mut self,
    ) -> Result<(Woke, bool, Option<Arc<crate::conn::StoreView>>)> {
        let RecvLoop {
            ref log,
            ref mut conn,
            ref mut st,
            ref mut rx,
            ref mut ctl_rx,
            ref mut loop_budget,
            ref mut parked_opens,
            run: RunArgs {
                daemon,
                ..
            },
            claim: CodeClaim {
                recv_code_path,
                ref mut recv_pake_done,
                ..
            },
            reads: StoreReads {
                ref mut held,
                ref mut read_losses,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // Read before the select: a code ceremony is in flight (see the
        // event wait below for why that shortens the wait).
        let ceremony_live = recv_code_path && !*recv_pake_done && !st.recv_cers.is_empty();
        loop_budget.idle();
        // The store read the event below is handled against, when it waited
        // for one (held_reads.rs), is set only in its handler's scope.
        debug_assert!(conn.store_view().is_none(), "a store view outlived its handler");
        let ready = held.next_ready();
        let from_ready = ready.is_some();
        let ready_view = ready.as_ref().and_then(|(_, view)| view.clone());
        let woke = if let Some((e, _)) = ready { Woke::Event(Some(e)) } else { tokio::select! {
            biased;
            // Warm-link reuse request from a sibling process. Handle it inline
            // (we own `conn`/`l2_muxes` here), then fall through like a tick. For
            // a non-daemon this branch pends forever (ctl_tx held, serve unspawned).
            req = ctl_rx.recv() => {
                crate::test_hooks::latmark("exec loop-woke");
                Woke::Ctl(req)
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
                // And while a read waits out its backoff after a loss, so it
                // is queued when the backoff ends, not up to 2s later.
                if parked_opens.is_empty()
                    && !ceremony_live
                    && !l2::mux::warm_exec_live()
                    && !read_losses.backing_off(Instant::now())
                {
                    if conn.links.values().any(|link| link.transport.is_some()) {
                        Duration::from_millis(250)
                    } else {
                        Duration::from_secs(2)
                    }
                } else {
                    Duration::from_millis(100)
                },
                crate::recv::events::next_ev(&mut *rx, &conn, !st.pending.is_empty()),
            ) => Woke::Event(match res {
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
            }),
        } };
        Ok((woke, from_ready, ready_view))
    }

    /// An event that dials on a held secret is held for a store read queued now;
    /// the rest is staged on its link (budget phase `periodic`).
    pub(in crate::recv::dispatch) fn admit_event(
        &mut self,
        ev: Option<Ev>,
        from_ready: bool,
        mut ready_view: Option<Arc<crate::conn::StoreView>>,
    ) -> (Option<(Ev, Option<net::SourceId>)>, Option<Arc<crate::conn::StoreView>>) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut devices,
            ref mut loop_budget,
            revoke: Revocation {
                ref revocation_reads,
                ..
            },
            reads: StoreReads {
                ref read_lane,
                ref mut read_seqs,
                ref mut held,
                ref mut read_losses,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        loop_budget.enter("periodic");
        // An event that dials on a held secret waits for a store read queued
        // now, after it arrived (held_reads.rs), and this pass runs as a tick;
        // one handed back by that read is handled against it, below.
        let ev = match ev {
            Some(ev) => {
                let ev = held.intercept(ev, from_ready);
                if ev.is_none() {
                    start_held_read(&mut *held, &mut *read_seqs, &read_lane, &host, &ports.store, &revocation_reads, &devices, &read_losses.held);
                }
                // A peer whose held events ran over their bound lost them
                // (held_reads.rs): its link goes too, so it starts over on a
                // new one and nothing of it is handled with a gap.
                for pid in held.take_overflowed() {
                    log.critical(&format!(
                        "tunlion: dropping the link to '{pid}': more than {} of its events (or {} MiB) waited behind a store read that has not come back",
                        held_reads::PEER_HELD_MAX,
                        held_reads::PEER_HELD_BYTES / (1024 * 1024)
                    ));
                    conn.retire_link(&pid, crate::conn::DropReason::WedgedLink);
                }
                ev
            }
            None => None,
        };
        // A held event is handled against its read only when staging hands
        // back that very event; when a replaying link swaps it behind an
        // older buffered one, the one handed back reads the live store, and
        // so does the held event when its replay delivers it (held_reads.rs).
        let ev = match ev {
            Some(ev) => {
                let (staged, swapped) = conn.stage_event_swapped(ev);
                if swapped || staged.is_none() {
                    ready_view = None;
                }
                staged
            }
            None => None,
        };
        if let Some((e, _)) = &ev {
            loop_budget.event(e.kind());
            loop_budget.detail(|| control_type(e));
        }
        (ev, ready_view)
    }
}
