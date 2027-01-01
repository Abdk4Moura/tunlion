//! What the store lanes finished (StoreLane): applied on the pass that
//! takes them.

use super::*;

/// How often the loop's store facts are rebuilt. A rebuild with no change is a
/// few stats; this bounds how stale a change made by another process (the
/// CLI) can be on the loop.
const FACTS_EVERY: Duration = Duration::from_secs(1);

/// Marks (`TUNLION_TEST_LATMARK`) one finished lane job's application on
/// the loop when it took more than a few ms.
struct ApplyMark(&'static str, Instant);

impl ApplyMark {
    fn new(label: &'static str) -> Self {
        Self(label, Instant::now())
    }
}

impl Drop for ApplyMark {
    fn drop(&mut self) {
        let took = self.1.elapsed();
        if took >= Duration::from_millis(5) {
            crate::test_hooks::latmark(&format!("exec applied {} {}ms", self.0, took.as_millis()));
        }
    }
}

impl RecvLoop<'_> {
    /// Queue the rebuild of the loop's store facts on the store lane, no more
    /// often than `FACTS_EVERY` (budget phase `facts`).
    pub(in crate::recv::dispatch) fn facts_refresh(&mut self) {
        let RecvLoop {
            ref loop_facts,
            ref mut loop_budget,
            reads: StoreReads { ref store_lane, .. },
            ticks: Ticks { ref mut facts_read, .. },
            ..
        } = *self;
        loop_budget.enter("facts");
        if facts_read.is_none_or(|t| t.elapsed() >= test_hooks::facts_every(FACTS_EVERY)) {
            *facts_read = Some(Instant::now());
            let facts = loop_facts.clone();
            store_lane.write("loop facts", move || {
                facts.refresh();
                StoreDone::FactsRefreshed
            });
        }
    }

    /// What the store lanes finished, applied in order (budget phase
    /// `store-lane`).
    pub(in crate::recv::dispatch) async fn store_lane(&mut self) -> Result<()> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref mut sio,
            ref mut sess,
            ref tx,
            ref mut devices,
            ref sync_tasks,
            ref writer_tasks,
            ref mut loop_budget,
            ref mut l2_muxes,
            #[cfg(feature = "pty-server")]
            ref mut pty_bindings,
            ref mut sender_exhausted,
            run: RunArgs {
                ref mut dir,
                ref mut shell_user,
                #[cfg(feature = "fleet")]
                ref fleet_trace,
                ..
            },
            claim: CodeClaim {
                code_claimed,
                ref mut session_parts,
                ref mut identity_nonces,
                ..
            },
            fleet: FleetLinks {
                ref mut fleet_pending,
                ref mut fleet_verified,
                #[cfg(feature = "fleet")]
                ref mut fleet_indexing,
                ref mut cert_renewing,
                ref mut exposing,
                ref mut provisional_held,
                ref mut fleet_deferred_offers,
                ref mut fleet_unlisted_hellos,
                ref mut fleet_standing,
                ref mut brokered,
                ref mut brokered_pids,
                ref mut known_channels,
                ..
            },
            revoke: Revocation {
                ref mut revocation_snap,
                ref mut revocation_sweep_now,
                ref mut expired_unrouted,
                ref mut revoked_secrets,
                ref mut forgotten_channels,
                ref mut revocation_waiters,
                ref mut access_sync_waiters,
                ref revocation_reads,
                ..
            },
            reads: StoreReads {
                ref store_lane,
                ref recv_lane,
                ref priority_lane,
                ref read_lane,
                ref mut scan_in_flight,
                ref mut warm_in_flight,
                ref mut warm_ready,
                ref mut read_seqs,
                ref mut revocation_answers,
                ref mut held,
                ref mut ctl_reads,
                ref mut read_losses,
                ref access_cache,
                ref mut authkey_channels,
                ref mut mesh_root_channel,
                ref mut mesh_backoff,
                ref mut gossip_owed,
                ref mut gossip_sent_fp,
                ..
            },
            mesh: MeshState {
                #[cfg(feature = "mesh")]
                ref l3,
                #[cfg(feature = "mesh")]
                ref mut l3_seen,
                #[cfg(feature = "mesh")]
                ref mut l3_verified,
                #[cfg(feature = "mesh")]
                ref mut l3_route,
                #[cfg(feature = "mesh")]
                ref mut l3_claims,
                ..
            },
            ticks: Ticks {
                ref mut lan_round_planning,
                ref mut lan_beacon_planning,
                ref mut arm_gate_read,
                ref mut facts_read,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // Store writes a peer asked for, finished off the loop (StoreLane):
        // apply what they mean for the loop's state.
        loop_budget.enter("store-lane");
        for done in store_lane
            .take_done()
            .into_iter()
            .chain(priority_lane.take_done())
            .chain(recv_lane.take_done())
            .chain(read_lane.take_done())
        {
            // A write the lanes finished that changed what the loop's facts
            // hold: they are rebuilt on the next pass, not within
            // `FACTS_EVERY` (`StoreDone::marks_facts_due`).
            if done.marks_facts_due() {
                *facts_read = None;
            }
            // A gate names an application that holds the loop (test hooks).
            let _applying = ApplyMark::new(done.label());
            match done {
                #[cfg(feature = "mesh")]
                StoreDone::L3AnnounceChecked(checked) => {
                    let L3AnnounceChecked {
                        pid,
                        transport_id,
                        transport,
                        ann,
                        ip,
                        cb,
                        who,
                        l3_name,
                        outcome,
                    } = checked;
                    // The check ran for one transport generation and one
                    // announce sequence; a reconnect or a newer announce
                    // in between supersedes it, and the newer announce
                    // carries its own check.
                    let current = conn.link(&pid).is_some_and(|l| {
                        l.transport_id == transport_id
                            && l.transport
                                .as_ref()
                                .is_some_and(|t| Arc::ptr_eq(t, &transport))
                    });
                    let current_seq = l3_seen.get(&pid).map(|a| a.seq) == Some(ann.seq);
                    if !(current && current_seq) {
                        log.debug(&format!(
                            "  l3-announce check for {pid} superseded while it ran; dropped"
                        ));
                        continue;
                    }
                    match outcome {
                        L3AnnounceOutcome::RefuseMismatch(message) => {
                            log.say(&log.paint(Tone::Warn, &format!("  {message}")));
                            continue;
                        }
                        L3AnnounceOutcome::RefusePromote { who, message } => {
                            log.say(&log.paint(
                                Tone::Warn,
                                &format!(
                                    "  {message} for device {who} - clearing provisional, no anchor written"
                                ),
                            ));
                            continue;
                        }
                        L3AnnounceOutcome::RefuseNotMember { message } => {
                            log.say_folded(&format!("  {message}"));
                            continue;
                        }
                        L3AnnounceOutcome::MemberNoRoute { message } => {
                            log.debug(&format!("  {message}"));
                            continue;
                        }
                        L3AnnounceOutcome::RefuseTakeover { message } => {
                            log.say(&log.paint(
                                Tone::Warn,
                                &format!("  takeover guard at overlay establishment: {message}"),
                            ));
                            continue;
                        }
                        outcome => {
                            let v4 = ann.addr_v4();
                            if let super::super::announce_gate::AnnounceVerdict::Refuse(why) =
                                super::super::announce_gate::judge_announce(&super::super::announce_gate::AnnounceFacts {
                                    seq: ann.seq,
                                    own_device_key: false,
                                    key_refused: false,
                                    cut_in_store: false,
                                    route_carries_datagrams: crate::recv::fleet::route_ok(conn, &pid, ann.relay_datagrams),
                                    admission: crate::access_gate::OverlayAdmission::Route,
                                    seq_fresh: true,
                                })
                            {
                                log.debug(&why.withheld_text(&who));
                                if let Some(l3) = l3.as_ref() {
                                    l3.set_peer_subnets(&pid, &transport, &[]).await;
                                }
                                continue;
                            }
                            if let Some(l3) = l3.as_ref() {
                                // The sequence high-water mark moves only for an
                                // announce that is ADMITTED (a refused one, from a
                                // device not yet a member, must not use up the
                                // number its admitted copy arrives with). Checked
                                // after verify, so an unauthenticated message
                                // cannot poison the last-seen map, and before the
                                // route, so a replay of a captured announce is no
                                // address rollback (see `accept_seq`).
                                if !l3.accept_seq(&ann.pubkey, ann.seq).await {
                                    log.debug(&super::super::announce_gate::AnnounceRefusal::StaleSequence(ann.seq).log_text(&pid));
                                    // Stale for the sequence, still this link's own
                                    // proof of a key admitted on another link: its
                                    // binding is recorded (the route is route_link's).
                                    if super::super::handlers::record_binding_of_admitted_key(
                                        l3_verified, &pid, &ann, &cb,
                                    ) {
                                        let v4 = ann.addr_v4();
                                        l3.attach_peer(&pid, &l3_name, ip.into(), Some(v4), Some(ann.pubkey), transport.clone())
                                            .await;
                                        l3_route.binding_changed();
                                    }
                                    continue;
                                }
                                l3.attach_peer(
                                    &pid,
                                    &l3_name,
                                    ip.into(),
                                    Some(v4),
                                    Some(ann.pubkey),
                                    transport.clone(),
                                )
                                .await;
                                if super::super::handlers::record_verified_announce_if(
                                    l3_verified,
                                    &pid,
                                    &ann,
                                    &cb,
                                    true,
                                ) {
                                    conn.note_announced_key(&pid, ann.pubkey);
                                    l3_route.binding_changed();
                                }
                                log.say_folded(&format!(
                                    "  {} L3 peer {l3_name} ({ip} / {v4})",
                                    log.paint(Tone::Ok, log.glyph_ok())
                                ));
                                // Only under a name the link proved.
                                if let Some(record) = crate::petname::overlay_record_name(
                                    conn.link(&pid).and_then(|l| l.verified_name.as_deref()),
                                ) {
                                    let store = ports.store.clone();
                                    tokio::spawn(async move {
                                        let _ = crate::sim_rt::run_blocking(move || {
                                            store.devices_touch(&record, Some(ip), Some(v4));
                                        })
                                        .await;
                                    });
                                }
                                match outcome {
                                    L3AnnounceOutcome::Busy => {
                                        log.debug(&format!(
                                            "  routes via {who} kept as they are: the access store is busy"
                                        ));
                                    }
                                    L3AnnounceOutcome::Proceed { acceptance, advertised } => {
                                        // ALWAYS restate, including the
                                        // empty case: a full restatement is
                                        // how a WITHDRAWAL is applied.
                                        l3.set_peer_subnets(&pid, &transport, &acceptance.accepted).await;
                                        let news = l3_claims.decided(&pid, ann.pubkey, &who, advertised, &transport, acceptance);
                                        l3_claims.note_facts(&pid, ann.verify_facts(&cb));
                                        say_route_news(log.as_ref(), &who, &news);
                                    }
                                    _ => unreachable!("refusals handled above"),
                                }
                            }
                        }
                    }
                }
                #[cfg(feature = "fleet")]
                StoreDone::FleetIndexed { pid, generation, device_pub, shown, result } => {
                    fleet_indexing.remove(&device_pub);
                    let line = match result {
                        Ok(stored) => {
                            // Bind the link to the record just created, as the
                            // hello's handler did when the write ran inline:
                            // without it the FIRST contact leaves verified_name
                            // unset until a later reconnect re-runs the lookup.
                            // Only the same link (generation), still proven by
                            // the same device key, and not bound meanwhile: a
                            // link that changed since is not the one the
                            // certificate named.
                            let bound = if let Some(l) = conn.link_mut(&pid).filter(|l| {
                                l.generation == generation
                                    && l.proved_key() == Some(device_pub)
                                    && l.verified_name.is_none()
                            }) {
                                l.verified_name = Some(stored.clone());
                                true
                            } else {
                                false
                            };
                            if bound {
                                crate::lan_glue::hello_if_proven(conn, &pid);
                            }
                            log.debug(&format!("fleet peer indexed as '{stored}'"));
                            format!("outcome=indexed why=indexed-new-record name={stored:?}")
                        }
                        Err(e) => {
                            log.debug(&format!("fleet peer not indexed: {e}"));
                            format!("outcome=not-indexed why=index-write-failed name={shown:?} err={e:?}")
                        }
                    };
                    fleet_hello_note(
                        log.as_ref(),
                        fleet_trace.as_deref(),
                        &format!("fhello-index pid={pid} {line} dev={}", hex::encode(device_pub)),
                    );
                }
                StoreDone::LanLearned { pid, name, paired, learned } => {
                    if !paired {
                        log.debug(&crate::liveness::lan_hello_ignored_line(&pid));
                    } else if learned {
                        log.debug(&format!("lan: learned {name}'s addresses from {pid}"));
                    }
                }
                StoreDone::CertRenewed { pid, device_pub, outcome } => {
                    cert_renewing.remove(&device_pub);
                    // Answer the device that asked, and only while the link
                    // still carries the key the certificate was signed for.
                    let asked = conn
                        .link(&pid)
                        .is_some_and(|l| l.proved_key() == Some(device_pub));
                    match (outcome, asked) {
                        (_, false) => log.debug(
                            "  cert renewal not answered: the requester's link is gone or changed",
                        ),
                        (CertRenewal::Unsigned, true) => {}
                        (CertRenewal::Refused, true) => {
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&json!({"type": "identity-cert-renew-error"}))
                                    .await;
                            }
                        }
                        (CertRenewal::Renewed { cert, deadline }, true) => {
                            if let Some(l) = conn.link_mut(&pid) {
                                l.identity_cert_expires = Some(deadline);
                            }
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&json!({
                                        "type": "identity-cert-renew-ack",
                                        "cert": cert.to_json(),
                                    }))
                                    .await;
                            }
                        }
                    }
                }
                StoreDone::CertAdopted => {}
                StoreDone::ProvisionalCleared => {}
                StoreDone::IdentityExposed { pid, nonce, cert, record, fps } => {
                    exposing.remove(&pid);
                    // The proof's record is on disk whether or not the link is
                    // still the one it answered; its end clears it.
                    provisional_held.insert(pid.clone());
                    // The proof answered the challenge held for this link
                    // when it was checked. A challenge re-issued since (a
                    // replaced transport, an expired hold) gets its own
                    // answer; a link that went has nothing to prove.
                    let held = nonce.is_some()
                        && identity_nonces.get(&pid).map(|(n, _, _)| *n) == nonce;
                    if !held || conn.link(&pid).is_none() {
                        log.debug(&format!(
                            "  identity proof for {pid} not applied: the link or the challenge it answered changed while it was recorded"
                        ));
                    } else if let Err(why) = crate::recv::identity::apply_identity_proof(
                        &mut *conn,
                        &pid,
                        &cert,
                        &record,
                        log.as_ref(),
                    ) {
                        log.say(&format!("l2: identity-expose dropped for {pid}: {why}"));
                    } else {
                        if let Some(l) = conn.link_mut(&pid) {
                            l.identity_proven_fps = fps;
                        }
                        let ridden = crate::recv::dispatch::ridden_links(l2_muxes).await;
                        let superseded = crate::recv::dispatch::retire_superseded_daemon_links(
                            &mut *conn,
                            &pid,
                            &cert.device_pub,
                            &ridden,
                        );
                        for old in &superseded.moved {
                            forget_dropped_fleet_link(
                                old,
                                fleet_pending,
                                fleet_verified,
                                fleet_standing,
                                fleet_deferred_offers,
                                fleet_unlisted_hellos,
                                None::<&mut HashMap<String, ()>>,
                                None::<&mut HashMap<String, ()>>,
                            );
                            #[cfg(feature = "mesh")]
                            if let Some(m) = l3.as_ref() {
                                m.end_link_pump(old).await;
                            }
                        }
                        for old in &superseded.retired {
                            sync_tasks.cancel_sync_for_pid(old, log.as_ref()).await;
                        }
                        identity_nonces.remove(&pid);
                        let standing = access_cache.peer_standing(&cert.device_pub);
                        if standing == crate::access_store::PeerStanding::Unknown {
                            // Not read just now: refused (fail closed), never
                            // told it was revoked (`Conn::cut_link`).
                            crate::recv::dispatch::drop_cut_hold(&st.pending_proven, &st.ready_withheld, &pid);
                            conn.cut_link(&pid, Some((&cert.device_pub, "")));
                        } else if standing == crate::access_store::PeerStanding::Cut {
                            // Nothing is released for a cut device's link, not
                            // even at the deadline.
                            crate::recv::dispatch::drop_cut_hold(&st.pending_proven, &st.ready_withheld, &pid);
                            let _ = retire_cut_devices(
                                &[cert.device_pub],
                                access_cache,
                                conn,
                                mesh_backoff,
                                ports,
                                log.as_ref(),
                                l2_muxes,
                                #[cfg(feature = "pty-server")]
                                pty_bindings,
                                sync_tasks,
                                fleet_pending,
                                fleet_verified,
                                fleet_standing,
                                fleet_deferred_offers,
                                #[cfg(feature = "mesh")]
                                l3_seen,
                                #[cfg(feature = "mesh")]
                                l3_verified,
                                #[cfg(feature = "mesh")]
                                l3.as_ref(),
                            )
                            .await;
                        } else if let Some((held_t, _deadline)) = {
                            // Proven: a withheld ChannelReady is released here,
                            // not again at the deadline.
                            st.ready_withheld.lock().unwrap_or_else(|e| e.into_inner()).remove(&pid);
                            st.pending_proven.lock().unwrap().remove(&pid)
                        } {
                            // Release held ChannelReady: Proven settled before timeout.
                            let _ = tx.send(Ev::sourced_channel_ready(pid.clone(), held_t));
                        }
                        // File offers deferred for this link's identity are
                        // decided on its proof, not at the end of their grace.
                        for mut ov in crate::recv::fleet::take_deferred_for(fleet_deferred_offers, &pid) {
                            log.debug(&format!("fleet: offer from {pid} decided on its identity proof"));
                            ov.value["__fleet_waited"] = serde_json::Value::Bool(true);
                            let _ = tx.send(ov.into_event(&pid));
                        }
                    }
                }
                StoreDone::Swept { pid, sid, sender, placed } => {
                    let reoffers = st
                        .completing
                        .remove(&(pid.clone(), sid))
                        .map(|c| c.reoffers)
                        .unwrap_or_default();
                    if placed? {
                        st.completed += 1;
                        if let Some(name) = sender {
                            conn.note_warm_use(&name);
                        }
                    }
                    for (p, ov) in reoffers {
                        let _ = tx.send(ov.into_event(&p));
                    }
                }
                StoreDone::RecvCompleted { pid, sid, ack_sid, id, sender, outcome } => {
                    let reoffers = st
                        .completing
                        .remove(&(pid.clone(), sid))
                        .map(|c| c.reoffers)
                        .unwrap_or_default();
                    match outcome {
                        Completion::Failed(e) => return Err(e),
                        Completion::Refused { fid, token, msg } => {
                            st.verify_fails.remove(&id);
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&protocol::refuse_msg(&fid, token, &msg))
                                    .await;
                            }
                        }
                        Completion::GaveUp { name } => {
                            log.critical(&log.paint(
                                Tone::Err,
                                &format!(
                                    "  {name}: whole-file checksum still wrong after {MAX_VERIFY_FAILS} re-fetches, refusing to accept a corrupt file (partial kept)"
                                ),
                            ));
                            st.verify_fails.remove(&id);
                        }
                        Completion::Refetch { inc, req_offset, restart_from_zero } => {
                            let mut inc = *inc;
                            let fails = st.verify_fails.entry(id.clone()).or_insert(0);
                            *fails += 1;
                            if restart_from_zero {
                                log.debug(&log.paint(
                                    Tone::Warn,
                                    &format!(
                                        "  {}: received all bytes but whole-file checksum FAILED (corrupt), re-fetching from 0 (attempt {})",
                                        inc.name, *fails
                                    ),
                                ));
                            } else {
                                log.debug(&log.paint(
                                    Tone::Warn,
                                    &format!(
                                        "  {}: TRUNCATED ({}/{}), checksum can't match yet; re-requesting the rest (attempt {})",
                                        inc.name,
                                        crate::present::human(req_offset),
                                        crate::present::human(inc.size),
                                        *fails
                                    ),
                                ));
                            }
                            writer_tasks.join_sid(&pid, sid, log.as_ref()).await;
                            inc.completion.reset(&inc.end_seen);
                            st.by_sid.insert((pid.clone(), sid), inc);
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&protocol::accept_msg(&id, req_offset))
                                    .await;
                            }
                        }
                        Completion::Unverified => {
                            st.completed += 1;
                            conn.note_completed_transfer(&pid, sender.as_deref());
                        }
                        Completion::NotPlaced => {
                            st.verify_fails.remove(&id);
                        }
                        Completion::Verified { name: nm } => {
                            st.verify_fails.remove(&id);
                            st.completed += 1;
                            conn.note_completed_transfer(&pid, sender.as_deref());
                            // BUG-ACKLOSS reproducer: tear the link DOWN at the
                            // instant the ack is due, so the sender never sees it and
                            // its transport observes ApplicationClosed(0,""). In
                            // `=once` mode this fires only the FIRST time, so a daemon
                            // receiver recovers (delivers) on the re-dial.
                            //
                            // RESTORED 2026-08-30. This arm was wired in 12a8db82 and
                            // was gone by the next commit, with no commit deleting it;
                            // the else-if chain survived MINUS its first arm, which is
                            // what a botched conflict resolution looks like. For ~620
                            // commits `cli/tests/ack-loss-repro.sh` set
                            // TUNLION_TEST_PREMATURE_CLOSE=1 and NOTHING READ IT, so
                            // its "premature" round ran an ordinary transfer and the
                            // promptness verdict measured the happy path.
                            // `hooks_that_nothing_calls` now fails if any hook loses
                            // its last call site again.
                            if test_hooks::premature_close_after_ack()
                                && !(test_hooks::premature_close_once()
                                    && test_hooks::premature_already_fired())
                            {
                                if test_hooks::premature_close_once() {
                                    test_hooks::premature_mark_fired();
                                }
                                log.say(&log.paint(
                                    Tone::Warn,
                                    &format!(
                                        "    [test] {nm} PREMATURE-CLOSE at ack (reproducing ack-loss / corpse)"
                                    ),
                                ));
                                // Drop first: its close releases a sync task parked in a write.
                                                                #[cfg(any(test, feature = "test-hooks"))]
                                conn.retire_link(&pid, crate::conn::DropReason::TestRepro);
                                #[cfg(not(any(test, feature = "test-hooks")))]
                                conn.retire_link(&pid, crate::conn::DropReason::PeerGone);
                                sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                            } else if test_hooks::suppress_delivery_ack() {
                                log.say(&log.paint(
                                    Tone::Warn,
                                    &format!("    [test] {nm} verified but SUPPRESSING delivery-ack"),
                                ));
                            } else if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&crate::recv::files::delivery_ack(
                                        &id,
                                        ack_sid,
                                        &ports.env.delivery,
                                    ))
                                    .await;
                                // OFF THE LOOP. The ack is already queued and
                                // goes out on its own; the flush only waits
                                // for the peer to acknowledge it, and a
                                // sender that reads the ack and exits never
                                // does. Unbounded inline, that parked the
                                // whole loop (gate 11c, G-k); bounded inline
                                // it still held the loop for up to
                                // ACK_FLUSH_BUDGET on every file whose sender
                                // left, which the loop budget (#731) reported
                                // as `handler/Control:file-end` 2007 ms. Nothing
                                // after this point depends on the flush, so it
                                // runs on its own task with the same bound.
                                let flush_t = t.clone();
                                tokio::spawn(async move {
                                    let _ = tokio::time::timeout(ACK_FLUSH_BUDGET, flush_t.flush()).await;
                                });
                                log.say(&log.paint(
                                    Tone::Dim,
                                    &format!("    {nm} verified (whole-file sha256 matched), acked"),
                                ));
                            }
                        }
                    }
                    // Re-offers of this transfer that waited for it: decide them
                    // now (a stored file is re-acked, anything else resumes).
                    for (p, ov) in reoffers {
                        let _ = tx.send(ov.into_event(&p));
                    }
                }
                StoreDone::LanDialPlanned { beacon, offline, plan } => {
                    match &beacon {
                        Some(name) => {
                            lan_beacon_planning.remove(name);
                        }
                        None => *lan_round_planning = None,
                    }
                    // Dial only what the loop still holds (a forget processed
                    // since the plan was read is not dialed; a sibling only
                    // while the fleet secret it was planned with is still
                    // ours) and has no link to now, judged against the plan's
                    // store read (no store read here). The dials run as their
                    // own tasks.
                    let mut missing = 0;
                    let fleet_rv = ports.identity.fleet_rv();
                    for t in plan.targets {
                        let held = if t.fleet {
                            fleet_rv.as_deref() == Some(t.secret.as_str())
                        } else {
                            devices.iter().any(|(n, s)| *n == t.name && *s == t.secret)
                                && !revoked_secrets.contains(&t.secret)
                        };
                        if held && !conn.has_link_to_in(&t.name, &plan.devices, &plan.revoked_secrets) {
                            missing += 1;
                            conn.lan_dial_to(&t.name, &t.secret, t.fleet, t.addrs);
                        }
                    }
                    if beacon.is_none() && offline && missing > 0 {
                        if let Some(l) = conn.lan.as_ref() {
                            l.query_soon();
                        }
                    }
                }
                StoreDone::FactsRefreshed => {
                    // The cadence runs from when the rebuild came back.
                    *facts_read = Some(Instant::now());
                }
                StoreDone::ArmGateRead { channel, armed } => {
                    // The cadence runs from when the read came back.
                    *arm_gate_read = Some(Instant::now());
                    // Channel-based (not room) because the server supports one
                    // room per socket. At the FRONT: appended after 64+ device
                    // channels it would be cut by the server's channel cap on
                    // every re-sync.
                    if let Some(ek) = channel {
                        let subscribed = sess.channels.contains(&ek);
                        if armed && !subscribed {
                            sess.prioritize_channel(ek.clone());
                            let _ = sio.emit("subscribe", json!({ "channels": [ek] })).await;
                        } else if !armed && subscribed {
                            sess.channels.retain(|c| c != &ek);
                            let _ = sio.emit("channel-goodbye", json!({ "channels": [ek] })).await;
                        }
                    }
                }
                StoreDone::WarmRead { seq, view, settings } => {
                    // The warm-hold tick's read: the tick runs on it in the
                    // warm-hold phase of this pass (phases/upkeep.rs), and
                    // only for the read in flight.
                    if warm_in_flight.take_for(seq).is_none() {
                        log.debug(&format!("tunlion: dropped warm-hold read {seq}: not the one in flight"));
                        continue;
                    }
                    if let Some(line) = read_losses.warm.ok("warm-hold") {
                        log.say(&line);
                    }
                    *warm_ready = Some((seq, view, settings));
                }
                StoreDone::CtlRead { seq, view } => {
                    // Served only to the requests that queued read `seq`
                    // (held_reads.rs, ReadBatch).
                    if !ctl_reads.read_done(seq, Arc::new(view)) {
                        log.debug(&format!("tunlion: dropped control read {seq}: not the one in flight"));
                    } else if let Some(line) = read_losses.ctl.ok("warm-link request") {
                        log.say(&line);
                    }
                }
                StoreDone::HeldRead { seq, view, pruned, gone } => {
                    // The read the held events wait for (held_reads.rs): the
                    // prune first, as each of them did inline, then the
                    // events, handed back in arrival order. Events that
                    // arrived while it was in flight get a read of their own.
                    // A result for a read that is not the one in flight is
                    // dropped whole: nothing waiting now was read by it.
                    if !held.inflight_is(seq) {
                        log.debug(&format!("tunlion: dropped held read {seq}: not the one in flight"));
                        continue;
                    }
                    if let Some(line) = read_losses.held.ok("held-event") {
                        log.say(&line);
                    }
                    let gone = devices_scan_prune(&mut *devices, &pruned, &gone);
                    if !gone.is_empty() {
                        revoked_secrets.extend(gone);
                        *revocation_sweep_now = true;
                    }
                    held.read_done(seq, Arc::new(view));
                    start_held_read(&mut *held, &mut *read_seqs, &read_lane, &host, &ports.store, &revocation_reads, &devices, &read_losses.held);
                }
                StoreDone::ReadLost(lost, why) => {
                    // A read whose job panicked never comes back: what waited
                    // for it is read again, never served on another read,
                    // after a backoff that grows with each loss in a row (so
                    // a read that always panics does not spin the loop). The
                    // log says so once per step of the backoff.
                    // Only the loss of the read in flight counts (a loss for
                    // any other read is dropped, as its result would be).
                    let mine = match lost {
                        ReadLost::Held(seq) => held.read_lost(seq),
                        ReadLost::Ctl(seq) => ctl_reads.read_lost(seq),
                        ReadLost::Scan(seq) => match scan_in_flight.take_for(seq) {
                            Some((forced, waiters)) => {
                                revocation_waiters.extend(waiters);
                                *revocation_sweep_now |= forced;
                                true
                            }
                            None => false,
                        },
                        ReadLost::Warm(seq) => warm_in_flight.take_for(seq).is_some(),
                    };
                    if !mine {
                        log.debug(&format!("tunlion: dropped a lost read ({lost:?}): not the one in flight"));
                        continue;
                    }
                    let ladder = match lost {
                        ReadLost::Held(_) => &mut read_losses.held,
                        ReadLost::Ctl(_) => &mut read_losses.ctl,
                        ReadLost::Scan(_) => &mut read_losses.scan,
                        ReadLost::Warm(_) => &mut read_losses.warm,
                    };
                    match ladder.lost(Instant::now(), lost.kind(), &why) {
                        Some(line) => log.critical(&line),
                        None => log.debug(&format!("tunlion: a store read was lost ({lost:?}: {why}); reading again after a backoff")),
                    }
                    // Queued now if its backoff allows, else by the pass
                    // that finds it over (the read sites below each pass).
                    match lost {
                        ReadLost::Held(_) => start_held_read(&mut *held, &mut *read_seqs, &read_lane, &host, &ports.store, &revocation_reads, &devices, &read_losses.held),
                        ReadLost::Ctl(_) => start_ctl_read(&mut *ctl_reads, &mut *read_seqs, &read_lane, &host, &read_losses.ctl),
                        // The next tick's read is queued by the warm-hold
                        // phase once the backoff allows.
                        ReadLost::Scan(_) | ReadLost::Warm(_) => {}
                    }
                }
                StoreDone::DevicesScanned { seq, facts } => {
                    // The devices scan's reads, done off the loop
                    // (devices_scan.rs): apply them as the inline scan did,
                    // and only for the scan that queued them.
                    let Some((forced, mut waiters)) = scan_in_flight.take_for(seq) else {
                        log.debug(&format!("tunlion: dropped devices scan {seq}: not the one in flight"));
                        continue;
                    };
                    if let Some(line) = read_losses.scan.ok("devices scan") {
                        log.say(&line);
                    }
                    // Forget / revoke, live. Runs FIRST so a forgotten secret is out of
                    // `devices` before anything below can re-add or dial it.
                    if let Some(sweep) = facts.sweep {
                        let snap = sweep.snap.clone();
                        let invalidate = forced;
                        // A link these facts do not cover (it came up, or proved a
                        // key, after the read was queued) is judged by another sweep,
                        // queued at once, never on missing facts.
                        let mut uncovered = false;
                        if snap.is_none() {
                            // A store that cannot be read is never "everything was
                            // forgotten"; the per-open gate fails closed on it anyway.
                            for req in waiters.drain(..) {
                                req.reply(&json!({ "ok": false, "error": "device store unreadable" }))
                                    .await;
                            }
                        } else {
                            *revocation_snap = snap;
                            // An explicit forget/revoke is a lifecycle invalidation;
                            // a plain add/rename must not cancel the fleet's builds.
                            // The per-peer invalidation runs AFTER the doomed set and
                            // the store-dropped device secrets are known (below), so
                            // forgetting A cannot cancel or block B.
                            revoked_secrets.extend(devices_scan_prune(&mut *devices, &sweep.pruned, &sweep.gone));
                            // Meeting places a now-revoked sibling brokered.
                            brokered.retain(|_, (sec, broker)| {
                                // Not covered: added since the read; kept until the
                                // next sweep judges it.
                                let keep = sweep.revoked(&broker.device_pub) != Some(true);
                                uncovered |= sweep.revoked(&broker.device_pub).is_none();
                                if !keep {
                                    revoked_secrets.insert(sec.clone());
                                }
                                keep
                            });
                            if !revoked_secrets.is_empty() {
                                let gone: std::collections::HashSet<String> =
                                    revoked_secrets.iter().map(|s| host.channel_of(s)).collect();
                                known_channels.retain(|c| !gone.contains(c));
                                let before = sess.channels.len();
                                sess.channels.retain(|c| !gone.contains(c));
                                if sess.channels.len() != before {
                                    sess.invalidate();
                                }
                            }
                            let mut doomed: Vec<(String, String)> = Vec::new();
                            // Doomed links whose device is still KNOWN and was revoked
                            // (the owner's signed roster delisted the sibling, or its
                            // certificate ran out): told "device revoked". A link cut
                            // by a forget is "not recognized" even while the record is
                            // still visible mid-write (see `link_cut_reason`).
                            let mut cut_as_revoked: std::collections::HashSet<String> = Default::default();
                            let mut unrouted: Vec<String> = Vec::new();
                            let held_pairs = &facts.paired;
                            for (pid, l) in &conn.links {
                                if l.swept_key().is_some_and(|p| sweep.revoked(&p).is_none()) {
                                    uncovered = true;
                                    continue;
                                }
                                let facts = crate::recv::revocation::LinkFacts {
                                    // LAN device reservations are bindings too; a LAN
                                    // fleet reservation exposes no device secret.
                                    secret: l.device_secret(),
                                    device_pub: l.swept_key(),
                                };
                                // Is this peer's key on the forget block? Read once:
                                // `forget` writes it before it drops the record.
                                let key_forgotten = l
                                    .swept_key()
                                    .as_ref()
                                    .is_some_and(|p| sweep.key_listed(p) == Some(true));
                                // Fleet auto-mesh: a sibling link is closed, not merely
                                // refused, when the owner withdrew the device (its
                                // roster no longer lists it) or its certificate ran
                                // out. Sibling links exist only because of that
                                // certificate, so nothing is left to carry.
                                let sibling_cut = crate::recv::revocation::sibling_link_must_close(
                                    l.is_sibling_link(),
                                    l.swept_key().as_ref(),
                                    l.identity_cert_expires,
                                    identity::now_secs(),
                                    &|p: &[u8; 32]| sweep.revoked(p) == Some(true),
                                );
                                let held_pair_for_device = l.device_secret().is_some_and(|secret| {
                                    held_pairs.iter().any(|(name, held)| {
                                        !held.is_empty()
                                            && held == secret
                                            && sweep.cert_for.get(name).cloned().flatten().is_some_and(|cert| {
                                                Some(cert.device_pub) == l.swept_key()
                                            })
                                    })
                                });
                                let revoked_identity_cut =
                                    crate::recv::revocation::revoked_identity_must_close(
                                        l.swept_key().as_ref(),
                                        held_pair_for_device,
                                        &|p: &[u8; 32]| sweep.revoked(p) == Some(true),
                                    );
                                let close = sibling_cut
                                    || revoked_identity_cut
                                    || crate::recv::revocation::link_must_close(
                                        &facts,
                                        &revoked_secrets,
                                        &|p: &[u8; 32]| sweep.key_listed(p) == Some(true),
                                    );
                                if close {
                                    let secret_forgotten =
                                        facts.secret.is_some_and(|s| revoked_secrets.contains(s));
                                    if crate::recv::revocation::link_cut_reason(
                                        secret_forgotten,
                                        key_forgotten,
                                    ) == crate::recv::revocation::LinkCut::Revoked
                                    {
                                        cut_as_revoked.insert(pid.clone());
                                    }
                                    doomed.push((pid.clone(), l.shown().to_string()));
                                } else if crate::recv::revocation::route_must_withdraw(
                                    l.swept_key().as_ref(),
                                    &|p: &[u8; 32]| sweep.revoked(p) == Some(true),
                                ) {
                                    unrouted.push(pid.clone());
                                }
                            }
                            if invalidate {
                                conn.invalidate_peers(&doomed, &revoked_secrets);
                            }
                            forgotten_channels.extend(revoked_secrets.iter().map(|s| host.channel_of(s)));
                            revoked_secrets.clear();
                            brokered_pids.retain(|p, by| {
                                uncovered |= sweep.revoked(&by.device_pub).is_none();
                                (conn.links.contains_key(p) || conn.direct_pending.contains_key(p))
                                    && sweep.revoked(&by.device_pub) != Some(true)
                            });
                            // Tell each doomed peer WHY before the link goes: a peer
                            // mid-exec or mid-send otherwise sees only a dead link and
                            // reports "link died" (exit 6) for what is a refusal. The
                            // link leaves routing now; its transport stays open only
                            // until the peer acks the refusal or a bounded budget runs
                            // out, on a task, never in this loop (a write returning Ok
                            // is not delivery: the close would discard it).
                            for (pid, label) in &doomed {
                                let f = if cut_as_revoked.contains(pid) {
                                    let key = conn.link(pid).and_then(|l| l.swept_key());
                                    conn.refuse_key(pid, key, None);
                                    crate::access_store::cert_revoked_frame(access_cache, key.as_ref())
                                } else {
                                    let refusal = crate::refusal::Refusal::new(crate::refusal::Code::Unrecognized, None);
                                    let mut f = json!({ "type": "link-revoked", "reason": refusal.reason });
                                    refusal.annotate(&mut f);
                                    f
                                };
                                conn.drop_link_after_refusal(pid, f);
                                l2_muxes.remove(pid);
                                fleet_pending.remove(pid);
                                fleet_verified.remove(pid);
                                fleet_standing.forget(pid);
                                fleet_deferred_offers.retain(|(p, _, _)| p != pid);
                                unrouted.push(pid.clone());
                                log.say(&format!(
                                    "closed the link to '{label}': it was forgotten or revoked here"
                                ));
                            }
                            // Their served sync tasks, all at once under ONE join bound
                            // (SYNC_JOIN_BOUND, 5 s) for the whole doomed set: that is
                            // the longest this revocation can hold the loop. A task
                            // parked in a write on a cut transport is released by the
                            // closer's close at REFUSAL_ACK_BUDGET (2 s), inside it.
                            let doomed_pids: Vec<&str> = doomed.iter().map(|(p, _)| p.as_str()).collect();
                            sync_tasks.cancel_sync_for_pids(&doomed_pids, log.as_ref()).await;
                            // An overlay route is the one thing a revoked device keeps
                            // without opening anything, so it goes with the revocation
                            // (this is the explicit forget path `remove_by_pid` is for).
                            #[cfg(feature = "mesh")]
                            for pid in &unrouted {
                                l3_seen.remove(pid);
                                l3_verified.remove(pid);
                                if let Some(m) = l3.as_ref() {
                                    m.remove_by_pid(pid).await;
                                }
                            }
                            let _ = &unrouted;
                            let closed = doomed.len();
                            // Links to a device revoked IN PLACE stay up to carry the
                            // refusal; count them so `demote --to cut` can say so.
                            let refused = conn
                                .links
                                .values()
                                .filter(|l| {
                                    crate::recv::revocation::route_must_withdraw(
                                        l.swept_key().as_ref(),
                                        &|p: &[u8; 32]| sweep.revoked(p) == Some(true),
                                    )
                                })
                                .count();
                            if uncovered {
                                *revocation_sweep_now = true;
                            }
                            // Answered once what was read before this scan is
                            // decided (AfterReads, released at the loop's top).
                            for req in waiters.drain(..) {
                                revocation_answers
                                    .defer(seq, (req, json!({ "ok": true, "closed": closed, "refused": refused })));
                            }
                        }
                    }
                    // Invitation ends are TIME, not store changes, so they are checked on
                    // every scan rather than on a snapshot change: a link whose device's
                    // invitation has ended loses its overlay route here (opens on it are
                    // refused by the gate, and its open sessions are cut by the live
                    // re-check in each serving loop).
                    {
                        let now = identity::now_secs();
                        let ended: Vec<(String, String)> = conn
                            .links
                            .iter()
                            .filter(|(pid, _)| !expired_unrouted.contains(*pid))
                            .filter_map(|(pid, l)| {
                                // A key the read did not cover is checked on the
                                // next scan (2 s), as a link that came up after an
                                // inline read was.
                                let d = l.swept_key()?;
                                facts
                                    .access
                                    .get(&d)
                                    .filter(|a| a.expired(now))
                                    .map(|_| (pid.clone(), l.shown().to_string()))
                            })
                            .collect();
                        for (pid, label) in ended {
                            expired_unrouted.insert(pid.clone());
                            log.say(&format!(
                                "access for '{label}' ended (its invitation expired): refusing it from here on"
                            ));
                            #[cfg(feature = "mesh")]
                            {
                                l3_seen.remove(&pid);
                                l3_verified.remove(&pid);
                                if let Some(m) = l3.as_ref() {
                                    m.remove_by_pid(&pid).await;
                                }
                            }
                        }
                        expired_unrouted.retain(|p| conn.links.contains_key(p));
                    }
                    let mut new_chans: Vec<String> = Vec::new();
                    for (n, s) in facts.paired.clone() {
                        let ch = host.channel_of(&s);
                        if known_channels.insert(ch.clone()) {
                            log.say(&format!("new device '{n}' paired, now reachable"));
                            devices.push((n, s));
                            new_chans.push(ch);
                        }
                    }
                    if !new_chans.is_empty() {
                        // Fast-path emit now; the session digest carries the durable
                        // subscription so a dropped emit self-repairs on the next tick.
                        for ch in &new_chans {
                            if !sess.channels.contains(ch) {
                                sess.channels.push(ch.clone());
                            }
                        }
                        sess.emit(&sio, "subscribe", json!({ "channels": new_chans }))
                            .await;
                    }
                    // A waiter always forces a sweep, so none is left here;
                    // any that were go to the next scan rather than unanswered.
                    revocation_waiters.extend(waiters);
                }
                StoreDone::Departed { pid, name } => {
                    if let Some(name) = name {
                        log.say(&format!(
                            "{} {name} departed; slot freed immediately",
                            log.paint(Tone::Dim, "·")
                        ));
                        if let Some(t) = conn.transport_of(&pid) {
                            let _ = t
                                .send_control(&json!({"type": "depart-ack", "name": name}))
                                .await;
                        }
                    }
                }
                StoreDone::GossipApplied {
                    pid,
                    outgoing,
                    inserted: _,
                    changed_decisions,
                    newly_cut_devices,
                    tamper_alert,
                    propagate_to,
                    covers,
                } => {
                    // A waiting `access-sync` hears its member's fingerprint:
                    // equal to ours means the member holds the change.
                    if covers.converged {
                        for w in access_sync_waiters.iter_mut() {
                            w.note_covered(&pid);
                        }
                        answer_finished_access_syncs(access_sync_waiters, conn);
                    }
                    // A membership change reached this device's store: the
                    // owner's statement of who is a member moved. Sweep NOW, so
                    // a sibling the owner removed loses its link at once, and
                    // re-try the fleet hellos held for not being a member yet.
                    // Only a change of decisions sets these in motion: audit
                    // records gossiped in are held, and nothing more.
                    if changed_decisions {
                        *revocation_sweep_now = true;
                        for (hp, hv) in std::mem::take(fleet_unlisted_hellos) {
                            if conn.links.contains_key(&hp) {
                                let _ = tx.send(hv.into_event(&hp));
                            }
                        }
                    }
                    let mut sends: Vec<(String, Value)> =
                        outgoing.into_iter().map(|m| (pid.clone(), m)).collect();
                    sends.extend(propagate_to);
                    spawn_send_controls(conn, gossip_sent_fp, gossip_owed, sends);
                    if let Some((dev, kind, seq)) = tamper_alert {
                        log.critical(&format!(
                            "history tamper detected for {dev}: {kind} at seq {seq}"
                        ));
                    }
                    if changed_decisions && !newly_cut_devices.is_empty() {
                        retire_cut_devices(
                            &newly_cut_devices,
                            access_cache,
                            conn,
                            mesh_backoff,
                            ports,
                            log.as_ref(),
                            l2_muxes,
                            #[cfg(feature = "pty-server")]
                            pty_bindings,
                            sync_tasks,
                            fleet_pending,
                            fleet_verified,
                            fleet_standing,
                            fleet_deferred_offers,
                            #[cfg(feature = "mesh")]
                            l3_seen,
                            #[cfg(feature = "mesh")]
                            l3_verified,
                            #[cfg(feature = "mesh")]
                            l3.as_ref(),
                        )
                        .await;
                    }
                    // New registry objects can add members. A device present on an
                    // access channel was refused, or passed over, while this device did
                    // not know it as a member: dial it now instead of when signaling
                    // next re-announces it.
                    if changed_decisions {
                        crate::recv::dispatch::dial_unlinked_members(
                            conn,
                            authkey_channels,
                            mesh_root_channel,
                            mesh_backoff,
                            log.as_ref(),
                        )
                        .await?;
                    }
                    #[cfg(feature = "mesh")]
                    if changed_decisions {
                        if let Some(m) = l3.as_ref() {
                            m.refresh_access().await;
                        }
                    }
                }
                StoreDone::GossipOutbound { messages } | StoreDone::Recorded { messages, .. } => {
                    spawn_send_controls(conn, gossip_sent_fp, gossip_owed, messages);
                }
                StoreDone::AccessTick {
                    messages,
                    authkey_channels: new_ak,
                    mesh_channel: new_mesh,
                    lapsed_devices,
                } => {
                    sync_access_channels(
                        sess,
                        sio,
                        authkey_channels,
                        mesh_root_channel,
                        new_ak,
                        new_mesh,
                    )
                    .await;
                    if !lapsed_devices.is_empty() {
                        evict_lapsed_devices(
                            &lapsed_devices,
                            conn,
                            mesh_backoff,
                            ports,
                            log.as_ref(),
                            l2_muxes,
                            #[cfg(feature = "pty-server")]
                            pty_bindings,
                            sync_tasks,
                            fleet_pending,
                            fleet_verified,
                            fleet_standing,
                            fleet_deferred_offers,
                            #[cfg(feature = "mesh")]
                            l3_seen,
                            #[cfg(feature = "mesh")]
                            l3_verified,
                            #[cfg(feature = "mesh")]
                            l3.as_ref(),
                        )
                        .await;
                    }
                    spawn_send_controls(conn, gossip_sent_fp, gossip_owed, messages);
                }
                StoreDone::ReconfigureSynced { req } => {
                    if let ReqKind::Reconfigure { key, .. } = &req.kind {
                        let key = key.clone();
                        #[allow(unused_mut)]
                        let mut live = ports
                            .servers
                            .apply_reconfigure(&key, &mut *dir, &mut *shell_user, &mut *sess, &sio)
                            .await;
                        // The ssh server reads the lend set at every login.
                        #[cfg(feature = "ssh-server")]
                        crate::ssh_server::set_lend(shell_user);
                        // The exit node in use follows the setting at once.
                        #[cfg(feature = "mesh")]
                        if let (true, Some(m)) = (key == "exit-node", l3.as_ref()) {
                            m.set_exit_pref(crate::mesh::route::ExitPref::parse(host.settings_get_str("exit-node").as_deref())).await;
                            live = true;
                        }
                        req.reply(&json!({ "ok": true, "live": live })).await;
                    }
                }
                StoreDone::AccessSynced {
                    req,
                    newly_cut_devices,
                    gossip_messages,
                    authkey_channels: new_ak,
                    mesh_channel: new_mesh,
                    lapsed_devices,
                } => {
                    // The store changed under this process (the CLI's access-sync):
                    // the loop's facts are rebuilt on the next pass, not within
                    // `FACTS_EVERY`.
                    *facts_read = None;
                    sync_access_channels(
                        sess,
                        sio,
                        authkey_channels,
                        mesh_root_channel,
                        new_ak,
                        new_mesh,
                    )
                    .await;
                    let mut closed = if newly_cut_devices.is_empty() {
                        0
                    } else {
                        retire_cut_devices(
                            &newly_cut_devices,
                            access_cache,
                            conn,
                            mesh_backoff,
                            ports,
                            log.as_ref(),
                            l2_muxes,
                            #[cfg(feature = "pty-server")]
                            pty_bindings,
                            sync_tasks,
                            fleet_pending,
                            fleet_verified,
                            fleet_standing,
                            fleet_deferred_offers,
                            #[cfg(feature = "mesh")]
                            l3_seen,
                            #[cfg(feature = "mesh")]
                            l3_verified,
                            #[cfg(feature = "mesh")]
                            l3.as_ref(),
                        )
                        .await
                    };
                    if !lapsed_devices.is_empty() {
                        closed += evict_lapsed_devices(
                            &lapsed_devices,
                            conn,
                            mesh_backoff,
                            ports,
                            log.as_ref(),
                            l2_muxes,
                            #[cfg(feature = "pty-server")]
                            pty_bindings,
                            sync_tasks,
                            fleet_pending,
                            fleet_verified,
                            fleet_standing,
                            fleet_deferred_offers,
                            #[cfg(feature = "mesh")]
                            l3_seen,
                            #[cfg(feature = "mesh")]
                            l3_verified,
                            #[cfg(feature = "mesh")]
                            l3.as_ref(),
                        )
                        .await;
                    }
                    #[cfg(feature = "mesh")]
                    if let Some(m) = l3.as_ref() {
                        m.refresh_access().await;
                    }
                    // The links told, by their device keys: the reply waits
                    // for each of them to answer or to go.
                    let told: std::collections::BTreeMap<String, [u8; 32]> = gossip_messages
                        .iter()
                        .filter_map(|(pid, _)| {
                            let key = conn.links.get(pid).and_then(crate::access_gate::peer_device_key)?;
                            Some((pid.clone(), key))
                        })
                        .collect();
                    spawn_send_controls(conn, gossip_sent_fp, gossip_owed, gossip_messages);
                    // Links still proving are not told by this sync: the
                    // reply waits for their proof (AccessSyncWaiter::proving).
                    let now = Instant::now();
                    let proving: std::collections::BTreeMap<String, Instant> = conn
                        .links
                        .keys()
                        .filter(|pid| !told.contains_key(*pid))
                        .filter_map(|pid| crate::conn::access_sync_proving_until(conn, pid, now).map(|u| (pid.clone(), u)))
                        .collect();
                    let waiter = AccessSyncWaiter {
                        req,
                        pending: told,
                        confirmed: Vec::new(),
                        lost: Vec::new(),
                        closed,
                        proving,
                        covered_early: Default::default(),
                    };
                    access_sync_waiters.push(waiter);
                    answer_finished_access_syncs(access_sync_waiters, conn);
                }
                StoreDone::AuthKeyHandled {
                    pid,
                    reply,
                    transport,
                    gossip_messages,
                    newly_cut_devices,
                    authkey_channels: new_ak,
                } => {
                    // Reply on the transport the request arrived on. A
                    // reconnect or adoption between the request and this job
                    // must not lose an admission, and a failed send is said.
                    match authkey_reply_route(transport) {
                        AuthKeyReplyRoute::Captured(t) => {
                            let log = log.clone();
                            tokio::spawn(async move {
                                send_authkey_reply(t, &pid, reply, log.as_ref()).await;
                            });
                        }
                        AuthKeyReplyRoute::ByPid => {
                            // No captured transport (an older event shape):
                            // use the current link, and still chunk, so the
                            // fallback cannot send an oversized control.
                            if let Some(t) = conn.transport_of(&pid) {
                                let log = log.clone();
                                tokio::spawn(async move {
                                    send_authkey_reply(t, &pid, reply, log.as_ref()).await;
                                });
                            }
                        }
                    }
                    if let Some(ak) = new_ak {
                        let mesh_copy = mesh_root_channel.clone();
                        sync_access_channels(
                            sess,
                            sio,
                            authkey_channels,
                            mesh_root_channel,
                            ak,
                            mesh_copy,
                        )
                        .await;
                    }
                    if !newly_cut_devices.is_empty() {
                        retire_cut_devices(
                            &newly_cut_devices,
                            access_cache,
                            conn,
                            mesh_backoff,
                            ports,
                            log.as_ref(),
                            l2_muxes,
                            #[cfg(feature = "pty-server")]
                            pty_bindings,
                            sync_tasks,
                            fleet_pending,
                            fleet_verified,
                            fleet_standing,
                            fleet_deferred_offers,
                            #[cfg(feature = "mesh")]
                            l3_seen,
                            #[cfg(feature = "mesh")]
                            l3_verified,
                            #[cfg(feature = "mesh")]
                            l3.as_ref(),
                        )
                        .await;
                    }
                    #[cfg(feature = "mesh")]
                    if !gossip_messages.is_empty() {
                        if let Some(m) = l3.as_ref() {
                            m.refresh_access().await;
                        }
                    }
                    spawn_send_controls(conn, gossip_sent_fp, gossip_owed, gossip_messages);
                }
                StoreDone::AuthKeyDeparted {
                    device,
                    gossip_messages,
                    newly_cut_devices,
                } => {
                    if !newly_cut_devices.is_empty() {
                        retire_cut_devices(
                            &newly_cut_devices,
                            access_cache,
                            conn,
                            mesh_backoff,
                            ports,
                            log.as_ref(),
                            l2_muxes,
                            #[cfg(feature = "pty-server")]
                            pty_bindings,
                            sync_tasks,
                            fleet_pending,
                            fleet_verified,
                            fleet_standing,
                            fleet_deferred_offers,
                            #[cfg(feature = "mesh")]
                            l3_seen,
                            #[cfg(feature = "mesh")]
                            l3_verified,
                            #[cfg(feature = "mesh")]
                            l3.as_ref(),
                        )
                        .await;
                    }
                    // The device said it is leaving: close its links whether or
                    // not this member recorded the departure.
                    evict_lapsed_devices(
                        &[(device, "ephemeral session ended")],
                        conn,
                        mesh_backoff,
                        ports,
                        log.as_ref(),
                        l2_muxes,
                        #[cfg(feature = "pty-server")]
                        pty_bindings,
                        sync_tasks,
                        fleet_pending,
                        fleet_verified,
                        fleet_standing,
                        fleet_deferred_offers,
                        #[cfg(feature = "mesh")]
                        l3_seen,
                        #[cfg(feature = "mesh")]
                        l3_verified,
                        #[cfg(feature = "mesh")]
                        l3.as_ref(),
                    )
                    .await;
                    #[cfg(feature = "mesh")]
                    if let Some(m) = l3.as_ref() {
                        m.refresh_access().await;
                    }
                    spawn_send_controls(conn, gossip_sent_fp, gossip_owed, gossip_messages);
                }
            }
        }

        // The sender's reconnect ladder ran out while a completion of its
        // bytes was running. Now that none is, fail as the exhaustion would
        // have if nothing was stored.
        if *sender_exhausted && st.completing.is_empty() {
            *sender_exhausted = false;
            if st.completed == 0 {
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
}

/// The route a finished auth-key reply takes. The transport captured with the
/// request is the session the challenge went out on, so it wins; only a reply
/// with none falls back to the pid lookup. Pure, so the choice is tested.
enum AuthKeyReplyRoute {
    Captured(Arc<dyn filament_transport::net::Transport>),
    ByPid,
}

fn authkey_reply_route(
    transport: Option<Arc<dyn filament_transport::net::Transport>>,
) -> AuthKeyReplyRoute {
    match transport {
        Some(t) => AuthKeyReplyRoute::Captured(t),
        None => AuthKeyReplyRoute::ByPid,
    }
}

/// Deliver an auth-key reply on the transport the request came in on. The
/// link list is deliberately not consulted again: a reconnect between the
/// request and the store job must not lose an admission. A reply larger than
/// one control message (the whole visible store travels in it) is split into
/// parts that each fit the transport, because an SCTP data channel caps a
/// message at 64 KiB. A failure is logged with the part and its size, never
/// dropped in silence.
async fn send_authkey_reply(
    t: Arc<dyn filament_transport::net::Transport>,
    pid: &str,
    reply: Value,
    log: &dyn crate::host::LogSink,
) -> bool {
    // The transport's own budget, capped by the direct transport's control
    // limit: a 1 MiB QUIC payload is still capped at 256 KiB before parsing,
    // so a part sized by max_payload alone would be rejected there.
    let max = t
        .max_payload()
        .min(filament_transport::control_limits::MAX_CONTROL_BYTES);
    let parts = crate::authkey_access::split_redeem_ack(&reply, max);
    let total = parts.len();
    for (i, part) in parts.iter().enumerate() {
        let len = part.to_string().len();
        match tokio::time::timeout(Duration::from_secs(5), t.send_control(part)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                // A lost admission is visible at the default verbosity: it is
                // the difference between a joiner being admitted and being told
                // that nobody answered.
                log.say(&format!(
                    "join-key reply to {pid} failed (part {}/{total}, {len} bytes): {e}",
                    i + 1
                ));
                return false;
            }
            Err(_) => {
                log.say(&format!(
                    "join-key reply to {pid} timed out (part {}/{total}, {len} bytes)",
                    i + 1
                ));
                return false;
            }
        }
    }
    true
}

/// The one way this loop sends control messages it built off the loop. An
/// access-gossip message is sent only when worth sending (no repeat of an
/// unasked fingerprint the link has not answered on the transport it goes
/// on), and each one sent owes the link a reply past the rate limit. A link
/// with no transport is sent nothing, and nothing is recorded for it.
fn spawn_send_controls(
    conn: &Conn,
    gossip_sent_fp: &mut HashMap<String, (u64, tunlion_objects::Hash)>,
    gossip_owed: &mut HashMap<String, u32>,
    messages: Vec<(String, Value)>,
) {
    for (pid, msg) in messages {
        let Some((transport_id, t)) = conn.links.get(&pid).and_then(|l| Some((l.transport_id, l.transport.clone()?))) else {
            continue;
        };
        if msg["type"].as_str().is_some_and(|t| t.starts_with("obj-gossip")) {
            if !crate::recv::dispatch::handlers::gossip_worth_sending(gossip_sent_fp, &pid, transport_id, &msg) {
                continue;
            }
            crate::recv::dispatch::handlers::note_gossip_sent(gossip_owed, &pid);
        }
        if let Some(line) = crate::access_store::gossip_trace_line("send", &pid, &msg) {
            conn.log.debug(&line);
        }
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(5), t.send_control(&msg)).await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn sync_access_channels(
    sess: &mut Session,
    sio: &filament_signal::Client,
    current_authkeys: &mut std::collections::BTreeSet<String>,
    current_mesh: &mut Option<String>,
    new_authkeys: std::collections::BTreeSet<String>,
    new_mesh: Option<String>,
) {
    let removed: Vec<String> = current_authkeys
        .difference(&new_authkeys)
        .cloned()
        .collect();
    if let Some(old_m) = current_mesh.take() {
        if new_mesh.as_deref() != Some(old_m.as_str()) {
            sess.channels.retain(|c| c != &old_m);
            let _ = sio
                .emit("channel-goodbye", json!({ "channels": [old_m] }))
                .await;
        }
    }
    if !removed.is_empty() {
        for ch in &removed {
            sess.channels.retain(|c| c != ch);
        }
        let _ = sio
            .emit("channel-goodbye", json!({ "channels": removed }))
            .await;
    }

    let mut added = Vec::new();
    if let Some(ref m) = new_mesh {
        if !sess.channels.contains(m) {
            sess.prioritize_channel(m.clone());
            added.push(m.clone());
        }
    }
    for ch in &new_authkeys {
        if !sess.channels.contains(ch) {
            sess.prioritize_channel(ch.clone());
            added.push(ch.clone());
        }
    }
    if !added.is_empty() {
        let _ = sio.emit("subscribe", json!({ "channels": added })).await;
    }
    *current_authkeys = new_authkeys;
    *current_mesh = new_mesh;
}

#[allow(clippy::too_many_arguments)]
async fn teardown_doomed_links(
    doomed: &[(String, String, Value)],
    reason_prefix: &str,
    conn: &mut Conn,
    mesh_backoff: &mut HashMap<String, (Instant, u32)>,
    #[cfg_attr(not(feature = "pty-server"), allow(unused_variables))] ports: &RecvPorts,
    log: &dyn LogSink,
    l2_muxes: &mut HashMap<String, Arc<l2::Mux>>,
    #[cfg(feature = "pty-server")] pty_bindings: &mut HashMap<String, HashMap<u32, String>>,
    sync_tasks: &SyncTasks,
    fleet_pending: &mut HashSet<String>,
    fleet_verified: &mut HashSet<String>,
    fleet_standing: &mut fleet_bind::Standing,
    fleet_deferred_offers: &mut Vec<(String, DeferredControl, Instant)>,
    #[cfg(feature = "mesh")] l3_seen: &mut HashMap<String, Announce>,
    #[cfg(feature = "mesh")] l3_verified: &mut HashMap<String, [u8; 32]>,
    #[cfg(feature = "mesh")] l3: Option<&Arc<dyn MeshTunnel>>,
) -> usize {
    for (pid, label, frame) in doomed {
        // A device whose membership ended keeps appearing on the access
        // channels; wait before adopting it again (doubling, capped).
        if let Some(uid) = conn.link(pid).and_then(|l| l.uid.clone()) {
            crate::recv::dispatch::note_mesh_backoff(
                mesh_backoff,
                &uid,
                Instant::now(),
            );
        }
        // Every live stream on the link ends with the refusal first, so a
        // mount, forward or sync on the other side is told why instead of
        // finding its link gone.
        if let (Some(mux), Some(reason)) = (l2_muxes.get(pid), frame["reason"].as_str()) {
            for sid in mux.live_sids().await {
                // The refusal's own code and name ride every stream's close:
                // the other side reads the cause from them, not the words.
                let mut close = json!({ "type": "l2-close", "sid": sid, "err": reason });
                for key in ["code", "as"] {
                    if let Some(v) = frame.get(key) {
                        close[key] = v.clone();
                    }
                }
                let _ = tokio::time::timeout(Duration::from_secs(2), mux.transport().send_control(&close)).await;
                mux.drop_stream(sid).await;
                let cause = (frame["type"].as_str() == Some("link-revoked")).then_some(crate::host::LiveCutCause::Revoked);
                log.say(&crate::liveness::stream_cut_line(cause, &reason));
            }
        }
        if conn.drop_link_after_refusal(pid, frame.clone())
            && frame["type"].as_str() == Some("link-revoked")
        {
            conn.cut_senders.push((pid.clone(), label.clone()));
        }
        #[cfg(feature = "pty-server")]
        crate::recv::servers::shell::retire_link(ports, pid, l2_muxes, pty_bindings).await;
        #[cfg(not(feature = "pty-server"))]
        l2_muxes.remove(pid);
        fleet_pending.remove(pid);
        fleet_verified.remove(pid);
        fleet_standing.forget(pid);
        fleet_deferred_offers.retain(|(p, _, _)| p != pid);
        log.say(&format!("closed the link to '{label}': {reason_prefix}"));
    }
    let doomed_pids: Vec<&str> = doomed.iter().map(|(p, _, _)| p.as_str()).collect();
    sync_tasks.cancel_sync_for_pids(&doomed_pids, log).await;
    #[cfg(feature = "mesh")]
    for (pid, _, _) in doomed {
        l3_seen.remove(pid);
        l3_verified.remove(pid);
        if let Some(m) = l3 {
            m.remove_by_pid(pid).await;
        }
    }
    doomed.len()
}

/// End every shell of these devices, attached OR detached, before their links
/// are torn down. The link teardown only DETACHES what is bound to the closing
/// link, which left a cut device's shell (and any it had already left
/// detached) running until the idle reaper (#927 review).
#[cfg(feature = "pty-server")]
async fn end_device_sessions<'a>(
    ports: &RecvPorts,
    devices: impl Iterator<Item = &'a [u8; 32]>,
    log: &dyn LogSink,
    why: &str,
) {
    for device in devices {
        let ended = ports.pty.end_device(device).await;
        if ended > 0 {
            log.say(&format!(
                "ended {ended} shell session(s) of a device whose access ended: {why}"
            ));
        }
    }
}

/// The links a cut closes: every link that names a cut key, proved or merely
/// claimed (a teardown errs toward closing, `access_gate::link_named_keys`).
/// Pure.
pub(in crate::recv::dispatch) fn cut_links<'a>(
    links: impl IntoIterator<Item = (&'a String, &'a crate::conn::Link)>,
    cut_keys: &[[u8; 32]],
) -> Vec<String> {
    let mut out: Vec<String> = links
        .into_iter()
        .filter(|(_, l)| crate::access_gate::link_named_keys(l).any(|k| cut_keys.contains(&k)))
        .map(|(pid, _)| pid.clone())
        .collect();
    out.sort();
    out
}

#[allow(clippy::too_many_arguments)]
async fn retire_cut_devices(
    cut_keys: &[[u8; 32]],
    access: &crate::access_store::SharedAccessStore,
    conn: &mut Conn,
    mesh_backoff: &mut HashMap<String, (Instant, u32)>,
    #[cfg_attr(not(feature = "pty-server"), allow(unused_variables))] ports: &RecvPorts,
    log: &dyn LogSink,
    l2_muxes: &mut HashMap<String, Arc<l2::Mux>>,
    #[cfg(feature = "pty-server")] pty_bindings: &mut HashMap<String, HashMap<u32, String>>,
    sync_tasks: &SyncTasks,
    fleet_pending: &mut HashSet<String>,
    fleet_verified: &mut HashSet<String>,
    fleet_standing: &mut fleet_bind::Standing,
    fleet_deferred_offers: &mut Vec<(String, DeferredControl, Instant)>,
    #[cfg(feature = "mesh")] l3_seen: &mut HashMap<String, Announce>,
    #[cfg(feature = "mesh")] l3_verified: &mut HashMap<String, [u8; 32]>,
    #[cfg(feature = "mesh")] l3: Option<&Arc<dyn MeshTunnel>>,
) -> usize {
    let mut doomed: Vec<(String, String, Value)> = Vec::new();
    for pid in cut_links(conn.links.iter(), cut_keys) {
        let Some(l) = conn.links.get(&pid) else { continue };
        let key = crate::access_gate::link_named_keys(l).find(|k| cut_keys.contains(k));
        doomed.push((pid.clone(), l.shown().to_string(), crate::access_store::cert_revoked_frame(access, key.as_ref())));
        conn.refuse_key(&pid, key, None);
    }
    #[cfg(feature = "pty-server")]
    end_device_sessions(ports, cut_keys.iter(), log, "frozen or removed in access store").await;
    teardown_doomed_links(
        &doomed,
        "frozen or removed in access store (device revoked)",
        conn,
        mesh_backoff,
        ports,
        log,
        l2_muxes,
        #[cfg(feature = "pty-server")]
        pty_bindings,
        sync_tasks,
        fleet_pending,
        fleet_verified,
        fleet_standing,
        fleet_deferred_offers,
        #[cfg(feature = "mesh")]
        l3_seen,
        #[cfg(feature = "mesh")]
        l3_verified,
        #[cfg(feature = "mesh")]
        l3,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn evict_lapsed_devices(
    lapsed: &[([u8; 32], &'static str)],
    conn: &mut Conn,
    mesh_backoff: &mut HashMap<String, (Instant, u32)>,
    #[cfg_attr(not(feature = "pty-server"), allow(unused_variables))] ports: &RecvPorts,
    log: &dyn LogSink,
    l2_muxes: &mut HashMap<String, Arc<l2::Mux>>,
    #[cfg(feature = "pty-server")] pty_bindings: &mut HashMap<String, HashMap<u32, String>>,
    sync_tasks: &SyncTasks,
    fleet_pending: &mut HashSet<String>,
    fleet_verified: &mut HashSet<String>,
    fleet_standing: &mut fleet_bind::Standing,
    fleet_deferred_offers: &mut Vec<(String, DeferredControl, Instant)>,
    #[cfg(feature = "mesh")] l3_seen: &mut HashMap<String, Announce>,
    #[cfg(feature = "mesh")] l3_verified: &mut HashMap<String, [u8; 32]>,
    #[cfg(feature = "mesh")] l3: Option<&Arc<dyn MeshTunnel>>,
) -> usize {
    let mut doomed: Vec<(String, String, Value)> = Vec::new();
    for (pid, l) in &conn.links {
        // Every key the link names, proved or merely claimed: a teardown
        // errs toward closing (`access_gate::link_named_keys`).
        let named: Vec<[u8; 32]> = crate::access_gate::link_named_keys(l).collect();
        if let Some((_, reason)) = named.iter().find_map(|k| lapsed.iter().find(|(lk, _)| lk == k)) {
            let f = json!({
                "type": crate::authkey_access::AUTHKEY_DENY_TYPE,
                "reason": reason,
                "code": crate::refusal::Code::MembershipEnded.as_wire(),
            });
            doomed.push((pid.clone(), l.shown().to_string(), f));
        }
    }
    #[cfg(feature = "pty-server")]
    end_device_sessions(ports, lapsed.iter().map(|(k, _)| k), log, "join key membership ended").await;
    teardown_doomed_links(
        &doomed,
        "join key membership ended",
        conn,
        mesh_backoff,
        ports,
        log,
        l2_muxes,
        #[cfg(feature = "pty-server")]
        pty_bindings,
        sync_tasks,
        fleet_pending,
        fleet_verified,
        fleet_standing,
        fleet_deferred_offers,
        #[cfg(feature = "mesh")]
        l3_seen,
        #[cfg(feature = "mesh")]
        l3_verified,
        #[cfg(feature = "mesh")]
        l3,
    )
    .await
}

#[cfg(test)]
mod authkey_reply_tests {
    use super::*;
    use std::sync::Mutex;

    struct Rec {
        max: usize,
        types: Mutex<Vec<String>>,
        sizes: Mutex<Vec<usize>>,
    }

    impl Default for Rec {
        fn default() -> Self {
            Self { max: 60 * 1024, types: Mutex::new(Vec::new()), sizes: Mutex::new(Vec::new()) }
        }
    }

    impl Rec {
        fn with_max(max: usize) -> Self {
            Self { max, ..Self::default() }
        }
    }

    #[async_trait::async_trait]
    impl filament_transport::net::Transport for Rec {
        async fn send_control(&self, msg: &Value) -> anyhow::Result<()> {
            self.types.lock().unwrap().push(msg["type"].as_str().unwrap_or("?").to_string());
            self.sizes.lock().unwrap().push(msg.to_string().len());
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        async fn flush(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            self.max
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    /// The route choice: a captured transport is used, and no captured
    /// transport is the only case that falls back to the pid lookup. Revert
    /// arm: return `ByPid` unconditionally (or ignore `transport`), and the
    /// first assertion fails.
    #[test]
    fn a_captured_transport_is_the_reply_route() {
        let rec = Arc::new(Rec::default());
        let t: Arc<dyn filament_transport::net::Transport> = rec.clone();
        assert!(matches!(
            authkey_reply_route(Some(t)),
            AuthKeyReplyRoute::Captured(_)
        ));
        assert!(matches!(authkey_reply_route(None), AuthKeyReplyRoute::ByPid));
    }

    /// The field defect: the reply was resolved by pid when the store job
    /// finished, so a reconnect or adoption in between silently dropped an
    /// admission. The reply now rides the transport the request arrived on.
    #[tokio::test]
    async fn the_reply_rides_the_transport_the_request_came_on() {
        let rec = Arc::new(Rec::default());
        let t: Arc<dyn filament_transport::net::Transport> = rec.clone();
        let sent = send_authkey_reply(
            t,
            "pid-gone",
            serde_json::json!({"type": "authkey-redeem-ack"}),
            &crate::host::NoLog,
        )
        .await;
        assert!(sent);
        assert_eq!(rec.types.lock().unwrap().as_slice(), ["authkey-redeem-ack"]);
    }

    /// A store snapshot larger than one data-channel message used to fail with
    /// "outbound packet larger than maximum message size" and no admission.
    /// The reply is now split into parts that each fit the transport.
    #[tokio::test]
    async fn a_reply_larger_than_one_message_is_sent_in_parts_that_fit() {
        let rec = Arc::new(Rec::default());
        let t: Arc<dyn filament_transport::net::Transport> = rec.clone();
        let objects: Vec<String> = (0..2000).map(|i| format!("{i:0>200}")).collect();
        let ack = serde_json::json!({
            "type": "authkey-redeem-ack",
            "root": "00",
            "groups": [],
            "ephemeral": false,
            "objects": objects,
        });
        assert!(serde_json::to_vec(&ack).unwrap().len() > 60 * 1024);
        assert!(send_authkey_reply(t, "pid", ack, &crate::host::NoLog).await);
        let types = rec.types.lock().unwrap().clone();
        let sizes = rec.sizes.lock().unwrap().clone();
        assert!(types.len() > 1, "the large ack was not split");
        assert!(types.iter().all(|t| t == crate::authkey_access::AUTHKEY_PART_TYPE));
        assert!(
            sizes.iter().all(|n| *n <= 60 * 1024),
            "a part exceeded the channel: {sizes:?}"
        );
    }

    /// A direct QUIC transport reports a 1 MiB payload, but its control reader
    /// rejects a message above 256 KiB before parsing. The sender must size
    /// parts by the smaller of the two, or a large ack is rejected on the path
    /// the join prefers.
    #[tokio::test]
    async fn a_direct_transport_is_capped_at_the_control_limit() {
        let rec = Arc::new(Rec::with_max(1024 * 1024));
        let t: Arc<dyn filament_transport::net::Transport> = rec.clone();
        // Over the 256 KiB direct control limit, under the 512 KiB join cap.
        let objects: Vec<String> = (0..1500).map(|i| format!("{i:0>200}")).collect();
        let ack = serde_json::json!({
            "type": "authkey-redeem-ack",
            "root": "00",
            "groups": [],
            "ephemeral": false,
            "objects": objects,
        });
        assert!(serde_json::to_vec(&ack).unwrap().len() > 256 * 1024);
        assert!(send_authkey_reply(t, "pid", ack, &crate::host::NoLog).await);
        let sizes = rec.sizes.lock().unwrap().clone();
        assert!(sizes.len() > 1, "a 256 KiB-plus ack was not split");
        assert!(
            sizes.iter().all(|n| *n <= 256 * 1024),
            "a part exceeded the direct control limit: {sizes:?}"
        );
    }
}
/// Tell the person what a route decision changed ([`crate::mesh::route_news`]):
/// the routes installed via `who` when the set moved, a withdrawal when it
/// emptied, and each new refusal worth reading. The same words at an
/// announce and at a later judgement (`l3_route_rejudge`).
#[cfg(feature = "mesh")]
pub(in crate::recv::dispatch) fn say_route_news(log: &dyn LogSink, who: &str, news: &[crate::mesh::RouteNews]) {
    use crate::mesh::RouteNews;
    for n in news {
        match n {
            RouteNews::Installed(set) => {
                log.say(&format!("  {} routes via {who}: {}", log.paint(Tone::Ok, log.glyph_ok()), set.join(", ")))
            }
            RouteNews::Withdrawn(set) => log.say(&format!("  routes via {who} withdrawn: {}", set.join(", "))),
            RouteNews::Refused(cidr, why) => {
                log.say(&log.paint(Tone::Warn, &format!("  {} {}", log.glyph_warn(), why.words(cidr, who))))
            }
        }
    }
}


#[cfg(test)]
mod gossip_link_instance_tests {
    use super::*;

    /// A transport that only carries.
    struct Carrier;

    #[async_trait::async_trait]
    impl filament_transport::net::Transport for Carrier {
        async fn send_control(&self, _msg: &Value) -> Result<()> {
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> Result<()> {
            Ok(())
        }
        async fn flush(&self) -> Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1024
        }
        fn is_dead(&self) -> bool {
            false
        }
        fn force_close(&self) {}
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    /// fleet-automesh setup, 2026-12-31: the owner sent its fingerprint on
    /// a member's WebRTC link, and the link moved to direct QUIC under the
    /// same sid. The member, still proving the new path, dropped what came
    /// meanwhile (gossip is heard only from a proven key). Once both ends
    /// were proven, the owner's hello on the new transport carried the same
    /// fingerprint and was suppressed as a repeat on that sid, the member's
    /// own unanswered one likewise, and the owner's grants never reached the
    /// member. A fingerprint not repeated is one not repeated on the same
    /// link instance (sid and transport): a new transport is a link the peer
    /// has heard nothing on.
    #[tokio::test]
    async fn a_fingerprint_goes_again_on_the_transport_that_replaced_its_links() {
        let (sio, _far) = filament_signal::Client::loopback().await.expect("loopback client");
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let host: Arc<dyn crate::host::HostServices> = Arc::new(crate::host::NoHost);
        let mut conn = Conn::for_command(
            filament_transport::TransportContext::default(),
            "http://127.0.0.1:9",
            sio,
            tx,
            "zz-me".to_string(),
            false,
            None,
            false,
            false,
            Arc::new(crate::host::NoLog),
            host.clone(),
        );
        let mut link = crate::shell_gate::link_fixture::link(host, Some([0x42u8; 32]), None);
        link.transport = Some(Arc::new(Carrier));
        conn.links.insert("sid-b".into(), link);
        let fp = crate::access_store::GossipMsg::Fingerprint { root: [0; 32], fp: [1; 32], count: 1, history_head: None, want_fp: false }
            .to_json();
        let (mut sent_fp, mut owed) = (HashMap::new(), HashMap::new());
        let sent = |owed: &HashMap<String, u32>| owed.get("sid-b").copied().unwrap_or(0);

        spawn_send_controls(&conn, &mut sent_fp, &mut owed, vec![("sid-b".to_string(), fp.clone())]);
        assert_eq!(sent(&owed), 1, "premise: the fingerprint went");
        spawn_send_controls(&conn, &mut sent_fp, &mut owed, vec![("sid-b".to_string(), fp.clone())]);
        assert_eq!(sent(&owed), 1, "premise: a repeat on the same link is not sent");

        // The link moves to a new transport (a direct upgrade), same sid.
        let l = conn.links.get_mut("sid-b").expect("link");
        l.transport = Some(Arc::new(Carrier));
        l.transport_id = crate::conn::next_transport_id();
        spawn_send_controls(&conn, &mut sent_fp, &mut owed, vec![("sid-b".to_string(), fp.clone())]);
        assert_eq!(sent(&owed), 2, "the hello on the new transport was suppressed as a repeat of the old one");
        spawn_send_controls(&conn, &mut sent_fp, &mut owed, vec![("sid-b".to_string(), fp)]);
        assert_eq!(sent(&owed), 2, "and is itself not repeated on that transport");
    }
}
