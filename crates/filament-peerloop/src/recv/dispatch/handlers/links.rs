//! Link lifecycle events: direct and WebRTC links coming up, failing, leaving.

use super::*;

impl RecvLoop<'_> {
    /// `Ev::DropLink(pid)`.
    pub(in crate::recv::dispatch) async fn on_drop_link(
        &mut self,
        pid: String,
    ) {
        let RecvLoop {
            ref log,
            #[cfg(feature = "pty-server")]
            ref mut ports,
            ref mut conn,
            ref sync_tasks,
            #[cfg(feature = "pty-server")]
            ref mut l2_muxes,
            #[cfg(feature = "pty-server")]
            ref mut pty_bindings,
            fleet: FleetLinks {
                ref mut bind_ours,
                ref mut bind_theirs,
                ref mut bind_source,
                ref mut bind_epoch,
                ref mut bind_challenge,
                ref mut bind_retired,
                ref mut fleet_pending,
                ref mut fleet_verified,
                ref mut fleet_deferred_offers,
                ref mut fleet_standing,
                ..
            },
            mesh: MeshState {
                #[cfg(feature = "mesh")]
                ref mut l3_seen,
                #[cfg(feature = "mesh")]
                ref mut l3_verified,
                ..
            },
            reads: StoreReads {
                ref mut gossip_rate,
                ref mut gossip_last_fp,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // A stream-local failure does not condemn a heartbeat-live link:
        // its streams fail individually, the link stays for the next one.
        // Only a link the manager does not hold Up is dropped here.
        let heartbeat_live = conn.link_liveness(&pid).usable_for_continuity();
        let transport_dead = conn
            .links
            .get(&pid)
            .and_then(|l| l.transport.as_ref())
            .is_some_and(|t| t.is_dead() || !t.is_alive());
        if conn.links.contains_key(&pid) && (!heartbeat_live || transport_dead) {
            log.debug(&format!(
                "tunlion: dropping zombie warm link to '{pid}' (black-holed a stream)"
            ));
            // Drop first: its close releases a sync task parked in a write.
            conn.retire_link(&pid, crate::conn::DropReason::WedgedLink);
            sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
            #[cfg(feature = "pty-server")]
            crate::recv::servers::shell::retire_link(
                &ports,
                &pid,
                &mut *l2_muxes,
                &mut *pty_bindings,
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
            gossip_rate.remove(&pid);
            gossip_last_fp.remove(&pid);
            #[cfg(feature = "mesh")]
            {
                l3_seen.remove(&pid);
                l3_verified.remove(&pid);
            }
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

    /// `Ev::Lan(e)`.
    pub(in crate::recv::dispatch) async fn on_lan(
        &mut self,
        e: filament_transport::lan::LanEvent,
    ) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref tx,
            ref mut devices,
            reads: StoreReads {
                ref store_lane,
                ..
            },
            sig: SignalingHeal {
                ref mut signaling_down_since,
                ..
            },
            mesh: MeshState {
                ref l3,
                ..
            },
            ticks: Ticks {
                lan_started,
                ref mut lan_beacon_planning,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        match e {
        filament_transport::lan::LanEvent::Found { name, addr } => {
            // Planned off the loop like the periodic round (the
            // device store and the LAN peer file are disk reads, and
            // so is `has_link_to`, which the plan's apply asks
            // against its own read); one plan per device in flight.
            let key = name.to_ascii_lowercase();
            let planning = lan_beacon_planning
                .get(&key)
                .is_some_and(|t| t.elapsed() < LAN_PLAN_STALE);
            // A cheap first look against the loop's own device list
            // (no store read), so a beacon from a device already
            // linked queues nothing.
            let linked = conn.has_link_to_in(&name, &devices, &HashSet::new());
            if filament_transport::lan::may_dial(signaling_down_since.is_some(), lan_started.elapsed())
                && !linked
                && !planning
            {
                if let Some(svc) = conn.lan.as_ref() {
                    lan_beacon_planning.insert(key.clone(), Instant::now());
                    let offline = signaling_down_since.is_some();
                    let plan = lan_dial_plan(
                        host.clone(),
                        ports.store.clone(),
                        l3.clone(),
                        svc.store.clone(),
                        Some((name, addr)),
                        ports.identity.fleet_rv(),
                    );
                    store_lane.run("lan dial plan (beacon)", async move {
                        StoreDone::LanDialPlanned { beacon: Some(key), offline, plan: plan.await }
                    });
                }
            }
        }
        e @ filament_transport::lan::LanEvent::Linked { .. } => {
            crate::lan_glue::on_linked(conn, &tx, e, log.as_ref());
        }
        // Phase 2 (pairing nearby) consumes this.
        filament_transport::lan::LanEvent::PairingNearby { .. } => {}
    }
    }

    /// `Ev::DirectReady(pid, t, route)`.
    pub(in crate::recv::dispatch) async fn on_direct_ready(
        &mut self,
        pid: String,
        t: Arc<dyn Transport>,
        route: &'static str,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref tx,
            run: RunArgs {
                yes,
                daemon,
                ..
            },
            claim: CodeClaim {
                recv_code_path,
                ref mut identity_nonces,
                ref mut recv_pake_done,
                ..
            },
            fleet: FleetLinks {
                ref mut brokered_pids,
                ref mut fleet_verified,
                ref mut fleet_standing,
                ..
            },
            reads: StoreReads {
                ref access_cache,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        if conn.peer_is_cut(&pid) {
            log.debug(&format!(
                "direct link from {pid} refused: frozen or removed in access store"
            ));
            t.force_close();
            return Ok(Step::NextPass);
        }
        let named_before = conn.link(&pid).and_then(|l| l.verified_name.clone());
        let verdict = conn.adopt_direct(&pid, t.clone(), route);
        let tkey = match verdict {
            crate::conn::DirectAdoption::Adopted { tkey, .. } => tkey,
            _ => return Ok(Step::NextPass),
        };
        // The adoption started the link's identity over: its fleet standing
        // ends too, and only a fresh hello on this transport earns it back.
        crate::recv::fleet::end_standing_on_adoption(fleet_verified, fleet_standing, &pid);
        // A direct link to a REMEMBERED device was authenticated by its
        // pair secret (the QUIC keying-material MAC), the proof a
        // WebRTC link gets from `pair-proof`. Only the pair-proof path
        // ever said so, so a daemon receiving from a known device over
        // QUIC (the usual case) never confirmed whose identity it had
        // verified. Said once, when the link first gains the name.
        if named_before.is_none() {
            if let Some(n) = conn.link(&pid).and_then(|l| l.verified_name.clone()) {
                if conn.store_devices().iter().any(|(d, _)| *d == n) {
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
        // Against the store read this event waited for
        // (held_reads.rs), like the adoption above.
        let view = conn.store_view();
        if let Some(l) = conn.link_mut(&pid) {
            crate::identity::resolve_peer_identity_in(l, view.as_deref());
        }
        if let Some(dk) = conn.link(&pid).and_then(|l| l.swept_key()) {
            if super::control_links::check_peer_cut(access_cache, &dk) {
                super::control_links::drop_cut_link_on_bind(conn, &pid, access_cache, log.as_ref());
                return Ok(Step::NextPass);
            }
        }
        let (idev_known, proven) = conn
            .link(&pid)
            .map(|l| {
                (
                    // claimed_key: a challenge is issued while the key is unproven, so it must see the claim.
                    l.claimed_key().is_some(),
                    l.is_proven(),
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
            *recv_pake_done,
            yes,
            daemon,
        ).await;
        let needs_challenge = (idev_known && !proven) || (!idev_known && consent_identity);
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
                    &mut *identity_nonces,
                )
                .await;
            // An identity port that registered no hold (it has no way to
            // challenge) must not swallow the link's ChannelReady: the
            // re-emit below only releases a hold that exists, so with none
            // the link would never become ready. Emit it now.
            if !proven_hold_registered(&st.pending_proven, &pid) {
                let _ = tx.send(Ev::sourced_channel_ready(pid, t));
                return Ok(Step::Proceed);
            }
            log.debug(&format!(
                "  identity challenge sent to {pid}, holding until Proven or timeout"
            ));
            // DirectReady-specific release policy: HOLD ChannelReady (do not
            // emit it here) and RE-EMIT it when the 3s hold expires, so a
            // direct link's gates never observe Inferred at all.
            st.ready_withheld.lock().unwrap_or_else(|e| e.into_inner()).insert(pid.clone());
            let hold_t = t.clone();
            let hold_tx = tx.clone();
            let hold_pending = st.pending_proven.clone();
            let hold_withheld = st.ready_withheld.clone();
            let hold_pid = pid.clone();
            tokio::spawn(async move {
                tokio::time::sleep(PROVEN_CHALLENGE_DEADLINE).await;
                if release_withheld_at_deadline(&hold_pending, &hold_withheld, &hold_pid) {
                    let _ = hold_tx.send(Ev::sourced_channel_ready(hold_pid, hold_t));
                }
            });
        } else {
            // Keep the transport's own source on the re-emit. An
            // unsourced ChannelReady hides which transport it belongs
            // to, so a replacement cannot retire the previous
            // transport's fleet nonces.
            let _ = tx.send(Ev::sourced_channel_ready(pid, t));
        }
        Ok(Step::Proceed)
    }

    /// `Ev::DirectWorkersReady(pid, workers, primary_source)`.
    pub(in crate::recv::dispatch) fn on_direct_workers_ready(
        &mut self,
        pid: String,
        workers: Vec<Arc<dyn Transport>>,
        primary_source: net::SourceId,
    ) {
        let RecvLoop {
            ref log,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        if conn.accept_workers_ready(&pid, workers, primary_source) {
            let count = conn.link(&pid).map(|l| l.workers.len()).unwrap_or(0);
            log.debug(&format!("worker transports ready: {pid} {count} workers"));
        } else {
            log.debug(&format!("stale worker transports refused: {pid}"));
        }
    }

    /// `Ev::DirectUpgradeReady(pid, t, route)`.
    pub(in crate::recv::dispatch) fn on_direct_upgrade_ready(
        &mut self,
        pid: String,
        t: Arc<dyn Transport>,
        route: &'static str,
    ) {
        let RecvLoop {
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        conn.stash_upgrade_standby(&pid, t, route);
    }

    /// `Ev::Stuck(pid, generation)`.
    pub(in crate::recv::dispatch) async fn on_stuck(
        &mut self,
        pid: String,
        generation: u32,
    ) -> Result<()> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref mut sender_exhausted,
            run: RunArgs {
                ref mut dir,
                keep_open,
                daemon,
                ref output,
                ref report,
                to_stdout,
                ..
            },
            claim: CodeClaim {
                ref mut paired,
                code_claimed,
                ref mut session_parts,
                ..
            },
            reads: StoreReads {
                ref recv_lane,
                ..
            },
            ticks: Ticks {
                ref mut stuck_while_connecting,
                ref mut wedge_hint_shown,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // Bug 5: repeated stuck before ANY byte arrived → hint at the
        // single-host mDNS wedge once.
        if !st.ever_received {
            *stuck_while_connecting += 1;
            if *stuck_while_connecting >= 2 {
                ports.daemon.maybe_hint_local_wedge(&mut *wedge_hint_shown);
            }
        }
        if conn
            .on_stuck(&pid, generation, "stuck while connecting")
            .await?
            && *paired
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
                *sender_exhausted = true;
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
        Ok(())
    }

    /// `ev @ (Ev::GraceExpired(..) | Ev::RetryLink(..))`.
    pub(in crate::recv::dispatch) async fn on_grace_or_retry(
        &mut self,
        ev: Ev,
    ) -> Result<()> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref mut sender_exhausted,
            run: RunArgs {
                ref mut dir,
                keep_open,
                daemon,
                ref output,
                ref report,
                to_stdout,
                ..
            },
            claim: CodeClaim {
                ref mut paired,
                code_claimed,
                ref mut session_parts,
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
        let exhausted = match ev {
            Ev::GraceExpired(pid, generation) => {
                conn.on_stuck(&pid, generation, "lost").await?
            }
            Ev::RetryLink(pid, generation) => conn.on_retry_due(&pid, generation).await?,
            _ => false,
        };
        if exhausted && *paired && !keep_open {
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
                *sender_exhausted = true;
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
        Ok(())
    }

    /// `Ev::PcState(pid, s)`.
    pub(in crate::recv::dispatch) async fn on_pc_state(
        &mut self,
        pid: String,
        s: String,
    ) {
        let RecvLoop {
            ref log,
            #[cfg(feature = "pty-server")]
            ref mut ports,
            ref mut conn,
            ref sync_tasks,
            ref mut l2_enabled,
            ref mut l2_muxes,
            ref mut pty_bindings,
            ..
        } = *self;
        let conn = &mut **conn;
        // L2: a dead/closed link must abort every tunnel stream it
        // carried so no pump hangs on a peer that's gone (design §3.5).
        if *l2_enabled && (s == "failed" || s == "closed" || s == "disconnected") {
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
                    &mut *pty_bindings,
                )
                .await;
            }
        }
        conn.on_pc_state(&pid, &s).await;
    }

    /// `Ev::PeerLeft(v)`.
    pub(in crate::recv::dispatch) async fn on_peer_left(
        &mut self,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut conn,
            ref mut st,
            ref mut sio,
            run: RunArgs {
                keep_open,
                daemon,
                ..
            },
            claim: CodeClaim {
                ref mut paired,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // Test hook (gate 18): peer-left delivery is best-effort in the
        // real world; this simulates the loss deterministically so the
        // quiet-exit fallback (G-k) can be exercised. SIGSTOP can't do
        // it, engine.io's ping timeout reaps a frozen client in ~30s
        // and the legit peer-left wins the race.
        if test_hooks::drop_peer_left() {
            return Ok(Step::NextPass);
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
                return Ok(Step::Exit);
            } else if *paired && !keep_open {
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
            && *paired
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
        Ok(Step::Proceed)
    }
}
