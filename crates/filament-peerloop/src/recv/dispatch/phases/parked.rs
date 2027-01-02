//! Opens parked on a decision (park.rs): settled, retried or refused.

use super::*;

impl RecvLoop<'_> {
    /// Opens parked on a decision: settled, retried or refused (budget phase
    /// `parked-opens`).
    pub(in crate::recv::dispatch) async fn parked_opens(&mut self) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut cleanup,
            ref mut conn,
            ref mut st,
            ref sync_tasks,
            ref mut loop_budget,
            ref mut l2_enabled,
            ref mut l2_muxes,
            ref mut pty_bindings,
            ref mut parked_opens,
            run: RunArgs {
                ref mut dir,
                ref mut shell_user,
                stop,
                ..
            },
            claim: CodeClaim {
                ref mut identity_nonces,
                ..
            },
            ticks: Ticks {
                ref mut settle_ticks,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        loop_budget.enter("parked-opens");
        if !parked_opens.is_empty() {
            let now = Instant::now();
            let mut fire = Vec::new();
            let mut expire = Vec::new();
            let mut stale = Vec::new();
            parked_opens.retain(|p| {
                let live = conn
                    .link(&p.pid)
                    // claimed_key: the sweep compares the held claim with the live one (IdentityChanged), proven or not.
                    .map(|l| (l.is_proven(), l.claimed_key(), l.generation));
                match sweep_arm(p.device_pub, p.generation, live, now, p.deadline) {
                    // The re-driven handler re-gathers everything fresh, so
                    // a revoke during the hold denies there.
                    SweepArm::Fire => {
                        fire.push(p.clone());
                        false
                    }
                    SweepArm::IdentityChanged => {
                        stale.push((p.clone(), "peer identity changed during hold"));
                        false
                    }
                    // The parked open belongs to the dead transport; deny
                    // rather than serving it there or lingering to expiry.
                    SweepArm::Replaced => {
                        stale.push((p.clone(), "link replaced during hold"));
                        false
                    }
                    SweepArm::Dropped => {
                        stale.push((p.clone(), "link dropped during hold"));
                        false
                    }
                    SweepArm::Expired => {
                        expire.push(p.clone());
                        false
                    }
                    SweepArm::Keep => true,
                }
            });
            // A close may only ride the SAME link generation the open was
            // parked on. sids are per-Mux and start at 0, so after a
            // reconnect the parked sid can name an unrelated live stream on
            // the new link -- sending there would kill someone else's
            // stream. When the generation moved, the denial is local-only
            // (the peer's own stream died with its old link anyway).

            for p in expire {
                // Name the link AND the fact that no proof arrived. A bare
                // "timed out settling" hid the single most important fact about
                // this failure for hours: the peer answered no challenge at all
                // (it is usually still re-establishing), as opposed to answering
                // with something we rejected.
                log.say(&format!(
                    "l2: {:?} open timed out settling ({}ms); denying -- {} answered no possession challenge",
                    p.kind, p.settle_ms, p.pid,
                ));
                if conn.link(&p.pid).map(|l| l.generation) == Some(p.generation) {
                    if let Some(t) = conn.transport_of(&p.pid) {
                        let _ = t
                            .send_control(&serde_json::json!({
                                "type": "l2-close",
                                "sid": p.sid,
                                "err": settle_timeout_reason(p.settle_ms),
                            }))
                            .await;
                    }
                } else {
                    log.say(&format!(
                        "l2: {:?} open expired on a replaced link; not answering",
                        p.kind
                    ));
                }
                // The link just failed its own identity probe for the whole
                // window, which is the strongest evidence we get that it is
                // stale (a live peer answers in milliseconds; observed live:
                // the peer answers, the frame never arrives, because the
                // connection it answers on is not the one we hold). Dropping
                // it stops `warm_link_for` from selecting it again, so the
                // caller's retry -- we send a RETRYABLE reason -- establishes
                // a fresh link instead of parking on the same corpse.
                // Drop first: its close releases a sync task parked in a write.
                conn.retire_link(&p.pid, crate::conn::DropReason::WedgedLink);
                sync_tasks.cancel_sync_for_pid(&p.pid, log.as_ref()).await;
            }
            for (p, reason) in stale {
                log.say(&format!("l2: {:?} open dropped: {reason}", p.kind));
                if conn.link(&p.pid).map(|l| l.generation) == Some(p.generation) {
                    if let Some(t) = conn.transport_of(&p.pid) {
                        let _ = t
                            .send_control(&serde_json::json!({
                                "type": "l2-close",
                                "sid": p.sid,
                                "err": reason,
                            }))
                            .await;
                    }
                }
            }
            // An open can outlive the challenge issued for it: the link may
            // have churned (re-adopted pid, replaced transport) between the
            // challenge and the park, and a proof nobody solicited never
            // arrives. Re-issue while it waits; the issuer dedupes on a LIVE
            // hold, so this cannot clobber an in-flight nonce.
            *settle_ticks = settle_ticks.wrapping_add(1);
            let retry_due = *settle_ticks % 3 == 0;
            for p in parked_opens.iter() {
                let Some(t) = conn.transport_of(&p.pid) else {
                    continue;
                };
                // A live hold for THIS transport normally means "already
                // challenged, do not clobber the nonce". Two exceptions,
                // both needed for a park to terminate in a proof:
                //   - the hold belongs to a REPLACED transport (the peer's
                //     answer can never arrive on the link we have now), and
                //   - the retry cadence fires: a challenge whose answer was
                //     lost in flight -- observed live, the peer logs
                //     "identity challenge answered" while the owner's frame
                //     dispatch never sees it -- must be retried on the SAME
                //     link, or the open waits out its whole window on a
                //     proof that no longer exists anywhere. Each retry puts
                //     a fresh nonce in the map and the peer answers the
                //     latest one, so a match is guaranteed once a frame
                //     survives.
                let held_same_link = st
                    .pending_proven
                    .lock()
                    .unwrap()
                    .get(&p.pid)
                    .map(|(held_t, deadline)| {
                        !ports.identity.hold_expired(*deadline) && Arc::ptr_eq(held_t, &t)
                    })
                    .unwrap_or(false);
                // A held nonce is still usable: RE-SEND the same challenge
                // (idempotent for the peer, and it cannot race the reply the
                // way a fresh nonce would). A fresh nonce is minted only when
                // the hold is absent, expired, or belonged to another
                // transport, which is exactly when the old nonce is dead.
                let nonce_alive = identity_nonces
                    .get(&p.pid)
                    .map(|(_, issued, _)| now.duration_since(*issued) < PROVEN_CHALLENGE_DEADLINE)
                    .unwrap_or(false);
                if held_same_link && nonce_alive {
                    if retry_due {
                        if ports
                            .identity
                            .resend_identity_challenge(&t, &p.pid, &mut *identity_nonces)
                            .await
                        {
                            log.debug(&format!(
                                "settle: re-sent the held identity challenge to {}",
                                p.pid
                            ));
                        }
                    }
                    continue;
                }
                ports
                    .identity
                    .issue_proven_challenge_and_hold(
                        &conn,
                        &p.pid,
                        &t,
                        &st.pending_proven,
                        &mut *identity_nonces,
                    )
                    .await;
                // The hold must not outlive its own deadline: the readiness
                // sites spawn this timer, and the settle re-drive has to as
                // well, or an expired hold lingers and suppresses later
                // challenges for the same link. Remove only if the deadline
                // we just installed is the one still there (a newer hold for
                // the same link must survive our timer).
                let pending = st.pending_proven.clone();
                let hold_pid = p.pid.clone();
                let installed = st
                    .pending_proven
                    .lock()
                    .unwrap()
                    .get(&hold_pid)
                    .map(|(_, d)| *d)
                    .unwrap_or_else(Instant::now);
                tokio::spawn(async move {
                    tokio::time::sleep(PROVEN_CHALLENGE_DEADLINE).await;
                    let mut m = pending.lock().unwrap();
                    if m.get(&hold_pid).map(|(_, d)| *d) == Some(installed) {
                        m.remove(&hold_pid);
                    }
                });
            }
            for p in fire {
                log.say(&format!("l2: {:?} open proven; re-driving", p.kind));
                let Some(t) = conn.transport_of(&p.pid) else {
                    crate::conn::dropped_no_transport(
                        log.as_ref(),
                        &p.pid,
                        &format!("parked {:?} open", p.kind),
                    );
                    continue;
                };
                match p.kind {
                    ParkKind::Exec => {
                        ports
                            .servers
                            .open_exec(
                                &mut *conn,
                                p.pid.clone(),
                                &p.v,
                                &shell_user,
                                &mut *l2_muxes,
                                *l2_enabled,
                                &mut *parked_opens,
                            )
                            .await;
                    }
                    ParkKind::Pty => {
                        crate::recv::servers::shell::open_pty(
                            &ports,
                            &mut *conn,
                            p.pid.clone(),
                            &p.v,
                            &shell_user,
                            &mut *l2_muxes,
                            &mut *pty_bindings,
                            *l2_enabled,
                            &mut *parked_opens,
                        )
                        .await;
                    }
                    ParkKind::SshSign => {
                        ports
                            .servers
                            .ssh_sign(
                                &mut *conn,
                                &p.pid,
                                t.clone(),
                                &p.v,
                                &mut *parked_opens,
                            )
                            .await;
                    }
                    ParkKind::Sync => {
                        // The re-drive re-checks transport under its own label;
                        // admission then resolves it again from the same link.
                        if stop.is_cancelled() {
                            continue;
                        }
                        if conn.transport_of(&p.pid).is_none() {
                            crate::conn::dropped_no_transport(
                                log.as_ref(),
                                &p.pid,
                                &format!("parked {:?} open", p.kind),
                            );
                            continue;
                        }
                        if let Some((sid, task)) = crate::recv::servers::dispatch_open_sync(
                            &ports,
                            host.as_ref(),
                            &mut *conn,
                            &p.pid,
                            &p.v,
                            &mut *l2_muxes,
                            &dir,
                            &mut *parked_opens,
                        )
                        .await
                        {
                            sync_tasks
                                .track_sync_task(p.pid.clone(), sid, task, log.as_ref())
                                .await;
                        }
                    }
                    // Parked only where mount is served.
                    #[cfg(not(feature = "mount-server"))]
                    ParkKind::Mount => {}
                    #[cfg(feature = "mount-server")]
                    ParkKind::Mount => {
                        let share_root = ports.daemon.fleet_share_root();
                        if let Some(task) = crate::recv::servers::open_mount(
                            &ports,
                            host.as_ref(),
                            &mut *conn,
                            &p.pid,
                            &p.v,
                            &mut *l2_muxes,
                            &share_root,
                            &mut *parked_opens,
                        )
                        .await
                        {
                            cleanup.tasks.push(task);
                        }
                    }
                    ParkKind::Forward => {
                        if let Some(task) = crate::recv::servers::open_forward(
                            &ports,
                            host.as_ref(),
                            &mut *conn,
                            p.pid.clone(),
                            &p.v,
                            &mut *l2_muxes,
                            *l2_enabled,
                            &mut *parked_opens,
                        )
                        .await
                        {
                            cleanup.tasks.push(task);
                        }
                    }
                }
            }
        }
    }
}
