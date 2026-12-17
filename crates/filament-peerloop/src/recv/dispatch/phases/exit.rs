//! Whether this receive is over: the one-shot exits and the quiet exit.

use super::*;

impl RecvLoop<'_> {
    /// Whether the receive is over: the one-shot exits and the quiet exit
    /// (budget phase `exit-checks`).
    pub(in crate::recv::dispatch) async fn exit_checks(&mut self) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref mut sio,
            ref mut loop_budget,
            run: RunArgs {
                keep_open,
                daemon,
                quiet_window,
                ref fleet_trace,
                ..
            },
            claim: CodeClaim {
                code_only,
                ..
            },
            fleet: FleetLinks {
                ref mut bind_challenge,
                ref mut fleet_pending,
                ref mut fleet_verified,
                ..
            },
            ticks: Ticks {
                ref mut last_quiet,
                ref mut digest_alone,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // Gate-18 Mode B DETERMINISTIC repro hook: simulate the post-completion
        // FLAP that contention triggers in the wild (the sender's departure puts
        // the receiver's link into the C4 reconnect loop). Once everything is on
        // disk, force each surviving link to go stuck repeatedly, reset its
        // attempts (mirroring the real flap's attempts-reset, so MAX_ATTEMPTS
        // can never cap it) and re-inject Ev::Stuck. On the BASELINE (no fix)
        // on_stuck re-establishes → link persists → conn.links never empties →
        // hang to timeout (RC=124). WITH the fix on_stuck drops on recv_done →
        // links empties → no link to churn next tick → quiet-exit fires. Driven
        // at LOOP level (not inside on_stuck) so the A/B tests the fix, not
        // itself.
        loop_budget.enter("exit-checks");
        if conn.recv_done && test_hooks::churn_after_complete() {
            let churn: Vec<(String, u32)> = conn
                .links
                .iter()
                .map(|(pid, l)| (pid.clone(), l.generation))
                .collect();
            for (pid, generation) in churn {
                if let Some(l) = conn.links.get_mut(&pid) {
                    l.attempts = 0; // mirror the real flap: cap never accumulates
                                    // Tear the data channel down so on_stuck's is_connected()
                                    // guard sees a dead link and the Stuck isn't swallowed.
                    if let Some(p) = &l.peer {
                        p.close().await;
                    }
                }
                let _ = conn.tx.send(Ev::Stuck(pid, generation));
            }
        }

        // #28 exit reconciliation: once everything is received and the only links
        // left are ones held open purely for their deferred-drop reap (their
        // sender's signaling left AFTER the transfer finished), there is nothing
        // in flight to protect, exit promptly instead of paying the full
        // TUNLION_ADOPT_ACTIVE_MS deferral. Restores the pre-#28 prompt exit; an
        // in-progress reconnect keeps `by_sid` non-empty and so is unaffected.
        if st.completed > 0
            && !keep_open
            && st.streams_idle()
            && st.pending.is_empty()
            && !conn.links.is_empty()
            && conn.only_deferred_links()
        {
            log.say(&format!(
                "done ({} file{}).",
                st.completed,
                if st.completed == 1 { "" } else { "s" }
            ));
            let _ = sio.disconnect().await;
            return Ok(Step::Exit);
        }

        // Bug 2: the transfer is COMPLETE and the sender's link is fully GONE
        // (dropped via peer-left, or via the grace/Mode-B path when peer-left
        // was lost). With no live link and nothing left to fetch there is
        // nothing to wait for, exit at once instead of holding out the full
        // rejoin window (peer-left case) or the quiet-exit window (lost-peer-left
        // case). Fenced exactly like the exits above: by_sid empty + no pending
        // questions, so a mid-transfer reconnect (which keeps `by_sid`
        // non-empty) is untouched, and --keep-open still lingers by design.
        if st.completed > 0
            && !keep_open
            && st.streams_idle()
            && st.pending.is_empty()
            && conn.links.is_empty()
        {
            conn.rejoin.waiting_rejoin = None;
            conn.present.clear_sticky();
            log.say(&format!(
                "done ({} file{}).",
                st.completed,
                if st.completed == 1 { "" } else { "s" }
            ));
            let _ = sio.disconnect().await;
            return Ok(Step::Exit);
        }

        // G-k fallback: everything done, nobody attached, no questions
        // outstanding, if that holds quietly for the quiet-exit window (10s
        // default, TUNLION_QUIET_EXIT_SECS overrides), the peer-left we were
        // counting on for a clean exit never arrived; exit anyway. C30 ph2:
        // ALSO satisfied when the server's digest says the room is empty and
        // no room-independent (channel) link remains, lingering dead links
        // can't block the exit when the server knows nobody's there.
        // A fleet link is room-INDEPENDENT, exactly like a pair-channel link, so
        // it must count here too. It can lack a pair secret (WebRTC fallback), and
        // without this a daemon holding only fleet links would read as "alone" and
        // take the quiet-exit path while peers are connected.
        let digest_says_alone = *digest_alone
            && conn.links.keys().all(|pid| {
                conn.links
                    .get(pid)
                    .map(|l| l.expected_secret.is_none() && l.lan_binding.is_none())
                    .unwrap_or(true)
                    && !fleet_pending.contains(pid)
                    && !fleet_verified.contains(pid)
            });
        // #28 Mode B: a dead link that keeps FLAPPING, on_stuck reconnect, or a
        // roster/session reconcile re-adopting the gone sender and re-arming
        // `expected_secret` so `digest_says_alone` never holds, must NOT block
        // this fallback once everything is received; `conn.links` may never
        // empty under churn (the RC=124 hang). Surgical: discriminate on link
        // HEALTH, not existence, a churning/reconnecting/dead link (never
        // `Ready`) does not block exit, but a healthy `Ready` link (e.g. a
        // bystander between two human-paced sends, gate 6) STILL does. So this is
        // a no-op for healthy peers, not a behaviour change, only a peer we've
        // lost contact with stops blocking. TUNLION_TEST_DISABLE_MODEB_DROP
        // restores the old links-gated behaviour so gate 18b proves the A/B
        // (baseline hangs, fix exits) with one binary.
        // A link whose transport is DEAD is not healthy whatever its presence
        // says. A direct QUIC link stays `Ready` after its peer is gone: the
        // sender ends its send half once the file is acked (the primary is then
        // `is_dead`), and nothing moves presence off `Ready` for a link that
        // simply stops. Gated on presence alone, a receiver whose sender vanished
        // over QUIC with its peer-left lost never quiet-exited (gate 18, RC=124
        // at 120 s, once same-host transfers stopped falling back to WebRTC).
        let no_healthy_link = conn.links.iter().all(|(pid, l)| {
            !matches!(l.presence, Presence::Ready)
                || !matches!(
                    conn.link_liveness(pid),
                    crate::link_manager::liveness::Liveness::Up { .. }
                )
        });
        let links_clear = if !test_hooks::disable_modeb_drop() {
            no_healthy_link
        } else {
            conn.links.is_empty() || digest_says_alone
        };
        // A one-time CODE receive has exactly one sender, and the code is spent.
        // A CLI sender leaves when its files are acked, which ends us above; a
        // BROWSER sender keeps its tab (and link) open, so `links_clear` never
        // held and `tunlion receive <code>` sat after "verified, acked" until
        // someone pressed Ctrl-C (launch matrix B03). Once everything offered is
        // received and the link has been idle for the quiet window, the session
        // is over: the same quiet exit, with a line that says why.
        if let Some(why) = quiet_exit_reason(
            st.completed,
            keep_open,
            st.streams_idle() && st.pending.is_empty(),
            links_clear,
            // The Mode B test hook restores the old links-gated exit wholesale,
            // so gate 18b's baseline still proves the drop matters.
            code_only && !test_hooks::disable_modeb_drop(),
        ) {
            match *last_quiet {
                None => *last_quiet = Some(Instant::now()),
                Some(since) if since.elapsed() > quiet_window => {
                    log.say(&log.paint(Tone::Dim, why));
                    log.say(&format!(
                        "done ({} file{}).",
                        st.completed,
                        if st.completed == 1 { "" } else { "s" }
                    ));
                    let _ = sio.disconnect().await;
                    return Ok(Step::Exit);
                }
                Some(_) => {}
            }
        } else {
            *last_quiet = None;
        }

        // Bounded challenge retry (recv/fleet_bind.rs): while a fleet link's
        // peer is not verified, re-send OUR nonce, the same value, on the
        // backoff. The peer answers every nonce with a hello, so one lost nonce
        // or one lost answer costs a backoff step, not the link's life. Runs on
        // ticks as well as events.
        if ports.identity.fleet_rv().is_some() {
            if !bind_challenge.is_empty() {
                let pairings = host.pairings();
                let now = Instant::now();
                let due: Vec<String> = bind_challenge
                    .iter()
                    .filter(|(p, c)| {
                        let installed = conn.link(p.as_str()).map(|l| fleet_bind::Epoch {
                            generation: l.generation,
                            source: l.source,
                        });
                        fleet_bind::retry_allowed(c, installed, fleet_verified.contains(p.as_str()), now)
                            && (fleet_pending.contains(p.as_str())
                                || crate::recv::fleet::shaped_link(&conn, p.as_str(), &pairings))
                    })
                    .map(|(p, _)| p.clone())
                    .collect();
                for p in due {
                    let Some(t) = conn.transport_of(&p) else { continue };
                    if t.channel_binding().is_some() {
                        continue;
                    }
                    let Some(c) = bind_challenge.get_mut(&p) else { continue };
                    let n = c.note_retry(now);
                    let nonce = c.nonce.clone();
                    let sent = t
                        .send_control(&json!({
                            "type": "l3-nonce",
                            "nonce": base64::engine::general_purpose::STANDARD.encode(&nonce),
                        }))
                        .await
                        .is_ok();
                    fleet_step(
                        log.as_ref(),
                        daemon,
                        fleet_trace.as_deref(),
                        &conn,
                        &p,
                        "sent-nonce",
                        &format!(
                            "{}-{n} nonce={}",
                            if sent { "retry" } else { "retry-send-failed" },
                            nonce_prefix(&nonce)
                        ),
                        "dtls",
                        "none",
                    );
                }
            }
        }
        Ok(Step::Proceed)
    }
}
