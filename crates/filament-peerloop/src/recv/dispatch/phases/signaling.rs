//! The signaling self-heal: silence probes, reconnects, and the watchdog.

use super::*;

/// How often the arm gate reads the owner key and the armed set.
const ARM_GATE_EVERY: Duration = Duration::from_secs(1);

impl RecvLoop<'_> {
    /// The signaling self-heal: silence probes, reconnects, the watchdog
    /// (budget phase `signaling-heal`).
    pub(in crate::recv::dispatch) async fn signaling_heal(
        &mut self,
        ev: &Option<(Ev, Option<net::SourceId>)>,
    ) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut cleanup,
            ref mut conn,
            ref mut sio,
            ref mut sess,
            ref tx,
            ref mut loop_budget,
            run: RunArgs {
                server,
                ref transport_context,
                ref my_uid,
                signaling_self_heal,
                ..
            },
            claim: CodeClaim {
                ref mut paired,
                ref mut claim_in_flight,
                ref mut claim_held_room,
                ..
            },
            sig: SignalingHeal {
                ref mut last_signaling,
                ref mut signaling_down_since,
                ref mut reconnect_attempt,
                ref mut last_reconnect_try,
                ref mut reconnect_wait,
                ref mut signaling_up_since,
                ref mut down_reason,
                ref mut probed_silence,
                ref mut signaling_log,
                ref mut health,
                ref mut reconnect_task,
                ..
            },
            reads: StoreReads {
                ref store_lane,
                ..
            },
            ticks: Ticks {
                ref mut digest_epoch_fresh,
                ref mut arm_gate_read,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // P2 (GAP-2): the OUTER RECONNECT / RE-ANNOUNCE loop for the long-lived
        // acceptor. Runs only in the daemon path; the one-shot recv/send paths
        // re-invoke fresh on failure and so never need it.
        loop_budget.enter("signaling-heal");
        if signaling_self_heal {
            // (1) Liveness accounting. Any inbound signaling event proves the
            // socket is alive; a successful `sync` ack (Ev::Synced) is the
            // strongest signal (the server answered). The fast-path close/error
            // callback marks the link down immediately, but ONLY for the
            // current connection: a close of one this loop already replaced is
            // history (see signaling_health, defect 1). Acting on it is what
            // turned one late close into an endless reconnect storm.
            //
            // An inbound event no longer resets the backoff ladder: the new
            // connection's own `welcome` did, so the ladder could never climb
            // (defect 2). Only a connection that stays up STABLE_AFTER does.
            let mut saw_down = false;
            match ev.as_ref().map(|(event, _)| event) {
                Some(Ev::SignalingDown(reason, closed)) => {
                    if signaling_health::close_is_current(*closed, sio.id()) {
                        saw_down = true;
                        *down_reason = reason.clone();
                    } else {
                        log.debug(&format!(
                            "  signaling: ignoring the close of replaced connection {closed} ({reason}); current is {}",
                            sio.id()
                        ));
                    }
                }
                Some(
                    Ev::Welcome(_)
                    | Ev::Synced(_)
                    | Ev::SignalingAlive
                    | Ev::PeerJoined(_)
                    | Ev::PeerLeft(_)
                    | Ev::Signal(_)
                    | Ev::KnownPeer(_)
                    | Ev::KnownPeerLeft(_)
                    | Ev::PairMatched(_)
                    | Ev::PairOk(_)
                    | Ev::PairCode(_)
                    | Ev::PairUsed(_)
                    | Ev::PairError(_),
                ) => {
                    *last_signaling = Instant::now();
                    *probed_silence = None;
                }
                _ => {}
            }

            // (2) Silence watchdog, the AUTHORITATIVE trigger. A hard TCP sever
            // fires no close callback, so we watch the inbound gap. Once it
            // exceeds the threshold, fire ONE forced `sync` (the heartbeat); if
            // the socket is alive the server's `synced` ack lands within a tick
            // and resets the gap. If the probe then goes unanswered for its own
            // window, the socket is dead, declare it down.
            //
            // The probe's window is measured from when it was SENT. It used to
            // be judged on the inbound gap alone, so after a freeze longer than
            // twice the threshold the very next loop iteration declared the link
            // dead before the probe could be answered, and re-dialed while the
            // old socket's close was still in flight (the storm's seed).
            let silence = net::signaling_silence_ms();
            let silent_ms = last_signaling.elapsed().as_millis() as u64;
            if signaling_down_since.is_none() {
                let mut declare: Option<String> = None;
                if saw_down {
                    declare = Some(format!("closed ({down_reason})"));
                } else if silent_ms >= silence {
                    match *probed_silence {
                        None => {
                            // Heartbeat probe: an ACK'd `sync` round-trip, the only
                            // liveness signal that works for a room-less idle
                            // acceptor. `sess.tick()` can't serve here: it returns
                            // early when there is no room (the `up` case) AND when
                            // the session is already confirmed-fresh, so on a quiet
                            // link it emitted nothing and the watchdog falsely
                            // reconnected every ~30 s, churning presence. The server
                            // acks `sync` unconditionally; the ack wakes the loop as
                            // Ev::SignalingAlive, which resets the gap below.
                            //
                            // Spawned, not awaited: the ack wait is up to 5 s
                            // and the ack already arrives as an event. Awaited
                            // here, a server that stopped answering (a
                            // blackholed route) parked this loop for 5 s per
                            // probe, so the daemon stopped answering its own
                            // control socket while signaling was down.
                            *probed_silence = Some(Instant::now());
                            {
                                let (sio, payload, tx) =
                                    (sio.clone(), sess.heartbeat_payload(), tx.clone());
                                tokio::spawn(async move { net::heartbeat(&sio, payload, tx).await });
                            }
                        }
                        Some(sent)
                            if silent_ms >= silence.saturating_mul(2)
                                && sent.elapsed() >= signaling_health::PROBE_WINDOW =>
                        {
                            declare = Some(format!("silent for {}s", silent_ms / 1000));
                        }
                        Some(_) => {}
                    }
                }
                if let Some(why) = declare {
                    let now = Instant::now();
                    *signaling_down_since = Some(now);
                    // The ladder restarts only if the link that just went down
                    // had been up long enough to count as stable.
                    *reconnect_attempt = signaling_health::attempt_after_close(
                        *reconnect_attempt,
                        signaling_up_since.map(|t| now.saturating_duration_since(t)),
                    );
                    *signaling_up_since = None;
                    *reconnect_wait = signaling_health::reconnect_delay(
                        *reconnect_attempt,
                        signaling_health::jitter_unit(),
                    );
                    *last_reconnect_try = now;
                    health.note_down(&why);
                    host.report_signaling(&health);
                    // Visible (not just debug): a node dropping off signaling was
                    // previously silent until it bit someone. Collapsed, so a
                    // link that keeps dropping cannot fill the disk with it.
                    if let Some(line) = signaling_log.admit(
                        "down",
                        &format!("signaling link {why}, reconnecting..."),
                        now,
                    ) {
                        log.say(&log.paint(Tone::Warn, &line));
                    }
                    ports
                        .daemon
                        .sdnotify_status("signaling down - reconnecting");
                }
            }

            // (3) Re-dial with bounded, jittered backoff. Idempotent: a fresh
            // `welcome` re-asserts room + channel subscriptions through the C30
            // session (sess.invalidate forces it next tick). Live DATA links are
            // NOT torn down, they ride independent WebRTC/QUIC transports and
            // keep flowing across the cosmetic signaling reconnect (the #28
            // contract).
            if signaling_down_since.is_some()
                && reconnect_task.is_none()
                && last_reconnect_try.elapsed() >= *reconnect_wait
            {
                *last_reconnect_try = Instant::now();
                *reconnect_attempt = reconnect_attempt.saturating_add(1);
                *reconnect_wait = signaling_health::reconnect_delay(
                    *reconnect_attempt,
                    signaling_health::jitter_unit(),
                );
                // Drop the old client (no-op if already gone). Its close, when
                // it lands, carries the old id and is ignored above.
                loop_budget.enter("signaling-disconnect");
                let _ = sio.disconnect().await;
                loop_budget.enter("signaling-heal");
                let (ctx, srv, tx2) = (transport_context.clone(), server.to_string(), tx.clone());
                *reconnect_task = Some(tokio::spawn(async move { net::reconnect_signaling(&ctx, &srv, tx2).await }));
            }
            if reconnect_task.as_ref().is_some_and(|t| t.is_finished()) {
                let joined = match reconnect_task.take() {
                    Some(t) => t.await.unwrap_or_else(|e| Err(anyhow::anyhow!("reconnect task: {e}"))),
                    None => Err(anyhow::anyhow!("no reconnect task")),
                };
                match joined {
                    Ok(new_sio) => {
                        *sio = new_sio;
                        *cleanup.signaling = Some(sio.clone());
                        conn.sio = sio.clone();
                        // C30: a fresh sid voids everything the server held,
                        // re-assert room + channels on the next tick. Re-fire
                        // the fast-path join/subscribe immediately too.
                        // A claim sent on the old socket died with it: its
                        // reply goes to a sid that no longer exists. Take the
                        // listening room back so this session stays visible,
                        // and say the code has to be typed again.
                        if *claim_in_flight {
                            if let Some(held) = claim_held_room.take() {
                                sess.resume_room(Some(held));
                                *claim_in_flight = false;
                                *paired = false;
                                log.say(&log.paint(
                                    Tone::Dim,
                                    "  the connection to the server dropped while claiming that code; type it again",
                                ));
                            }
                        }
                        loop_budget.enter("signaling-resubscribe");
                        sess.invalidate();
                        // The re-subscribe below (and the `sync` emitted by
                        // `sess.tick`) puts every known-device channel back on
                        // the new socket BEFORE any digest is acted on. The
                        // first digest is still skipped as an absence signal:
                        // the peer's own new sid may not have resubscribed yet.
                        *digest_epoch_fresh = true;
                        conn.reset_digest_reconcile();
                        if let Some(room) = sess.room.clone() {
                            sess.emit(
                                &sio,
                                "join",
                                json!({ "room": room, "name": ports.env.display_name, "uid": my_uid }),
                            )
                            .await;
                        }
                        if !sess.channels.is_empty() {
                            let chans = sess.channels.clone();
                            sess.emit(&sio, "subscribe", json!({ "channels": chans }))
                                .await;
                        }
                        sess.tick(&sio).await;
                        // optimistic: a clean connect proves reachability.
                        *last_signaling = Instant::now();
                        *signaling_down_since = None;
                        *signaling_up_since = Some(Instant::now());
                        *probed_silence = None;
                        loop_budget.enter("signaling-heal");
                        health.note_redialed();
                        host.report_signaling(&health);
                        // Visible: pairs with the "reconnecting..." line so the
                        // recovery is observable end to end. Collapsed with it.
                        if let Some(line) = signaling_log.admit(
                            "up",
                            "signaling reconnected, re-announcing presence",
                            Instant::now(),
                        ) {
                            log.say(&log.paint(Tone::Ok, &line));
                        }
                        ports.daemon.sdnotify_status("up - serving");
                    }
                    Err(e) => {
                        // DEBUG, resilience internal (signaling reconnect retry).
                        log.debug(&log.paint(
                            Tone::Dim,
                            &format!(
                                "  signaling reconnect failed ({e}), retrying in {}ms",
                                reconnect_wait.as_millis()
                            ),
                        ));
                    }
                }
            }
        }

        // Arm-gate: toggle enrollment-channel subscription EVERY loop iteration
        // based on the armed set. Channel-based (not room) because the server
        // supports 1 room/socket. This MUST run at loop top-level, not nested in
        // the signaling-reconnect Ok arm: a stable daemon (signaling never down)
        // would otherwise never subscribe and no ephemeral device could enroll.
        loop_budget.enter("signaling-arm-gate");
        // The owner key is read from the access store and the armed set from
        // its file: reads that held the loop for as long as a loaded disk took
        // (signaling-arm-gate/BuildWake, 2 to 2.7 s). They are queued on the
        // store lane; the subscribe or goodbye is decided on the pass that
        // applies them (StoreDone::ArmGateRead).
        if arm_gate_read.is_none_or(|t| t.elapsed() >= ARM_GATE_EVERY) {
            *arm_gate_read = Some(Instant::now());
            let (host, identity) = (host.clone(), ports.identity.clone());
            store_lane.write("arm-gate read", move || {
                let channel = host.owner_pub().map(|p| identity.enroll_channel(&p));
                StoreDone::ArmGateRead { channel, armed: identity.is_armed() }
            });
        }
    }
}
