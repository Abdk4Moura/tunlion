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
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut cleanup,
            ref mut conn,
            ref mut st,
            ref mut sio,
            ref mut sess,
            ref tx,
            ref mut devices,
            ref sync_tasks,
            ref writer_tasks,
            ref mut loop_budget,
            ref mut l2_enabled,
            ref mut l2_muxes,
            ref mut pty_bindings,
            ref mut parked_opens,
            ref mut sender_exhausted,
            run: RunArgs {
                ref code,
                ref mut dir,
                yes,
                keep_open,
                ref expect_sha256,
                ref remember,
                daemon,
                ref output,
                ref mut shell_policy,
                ref mut shell_user,
                ref report,
                stop,
                to_stdout,
                ref my_uid,
                fleet_offer_grace,
                ref fleet_trace,
                ..
            },
            claim: CodeClaim {
                ref mut paired,
                ref mut sender_cancelled,
                code_claimed,
                ref mut session_parts,
                ref mut claim_in_flight,
                ref mut claim_held_room,
                code_only,
                recv_code_path,
                ref recv_pake_template,
                ref mut identity_nonces,
                ref mut recv_pending_direct,
                ref mut recv_identity_hold,
                ref mut recv_identity_resent,
                ref mut recv_pake_done,
                ref mut recv_code_rebuilt_said,
                ref mut code_authority_cache,
                recv_pake_budget,
                ref mut recv_pake_overall_deadline,
                ref mut recv_pake_heard,
                ..
            },
            fleet: FleetLinks {
                ref mut bind_ours,
                ref mut bind_theirs,
                ref mut bind_source,
                ref mut bind_resets,
                ref mut bind_epoch,
                ref mut bind_challenge,
                ref mut bind_retired,
                ref mut fleet_pending,
                ref mut fleet_arm_at,
                ref mut fleet_verified,
                #[cfg(feature = "fleet")]
                ref mut fleet_indexing,
                ref mut cert_renewing,
                ref mut exposing,
                ref mut fleet_deferred_offers,
                #[cfg(feature = "fleet")]
                ref mut fleet_unlisted_hellos,
                ref mut fleet_standing,
                ref mut brokered,
                ref mut brokered_pids,
                ..
            },
            revoke: Revocation {
                ref mut revocation_sweep_now,
                ref mut revoked_secrets,
                ref mut forgotten_channels,
                ref mut unrecognized_pids,
                ref revocation_reads,
                ..
            },
            reads: StoreReads {
                ref store_lane,
                ref recv_lane,
                ref read_lane,
                ref mut read_seqs,
                ref mut held,
                ref mut read_losses,
                ..
            },
            sig: SignalingHeal {
                ref mut signaling_down_since,
                ..
            },
            mesh: MeshState {
                ref l3,
                #[cfg(feature = "mesh")]
                ref mut l3_seen,
                ..
            },
            ticks: Ticks {
                lan_started,
                ref mut digest_epoch_fresh,
                ref mut digest_alone,
                ref mut stuck_while_connecting,
                ref mut wedge_hint_shown,
                ref mut last_warm_hold_tick,
                ref mut lan_beacon_planning,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // The store read this event waited for (held_reads.rs), for its
        // handler only: the scope ends right after it (or with the pass, on
        // any way out of it), before anything else reads the store.
        let store_scope = conn.scope_store_view(ready_view.take());
        loop_budget.enter("handler");
        match ev {
            // A sid left a channel we watch: forget it from the roster so
            // warm-hold never dials a departed instance (see on_known_peer_left).
            Ev::KnownPeerLeft(v) => {
                conn.on_known_peer_left(&v);
            }
            // A warm-reuse open found this held link black-holing new streams
            // (zombie: alive at QUIC, dead for data). Drop it so the proactive
            // re-connect forms a fresh, healthy held link and warm-reuse goes
            // back to instant. Live DATA links are untouched (each ssh/pty op
            // rides its own stream; the dropped link had no working stream).
            Ev::DropLink(pid) => {
                if conn.links.contains_key(&pid) {
                    log.debug(&format!(
                        "tunlion: dropping zombie warm link to '{pid}' (black-holed a stream)"
                    ));
                    // Drop first: its close releases a sync task parked in a write.
                    conn.drop_link(&pid);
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
                    #[cfg(feature = "mesh")]
                    l3_seen.remove(&pid);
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
            Ev::PairMatched(v) => {
                *claim_in_flight = false;
                *claim_held_room = None; // the desire moves to the matched room
                let room = v["room"].as_str().unwrap_or_default().to_string();
                log.say(&format!(
                    "  {} code accepted, joining sender",
                    log.paint(Tone::Ok, log.glyph_ok())
                ));
                sess.room = Some(room.clone()); // C30: desire moves; session repairs if the join dies
                sess.touch();
                sess.emit(
                    &sio,
                    "join",
                    json!({ "room": room, "name": ports.env.display_name, "uid": my_uid }),
                )
                .await;
            }
            // C30: server confirmed our session digest. Phase 2: reconcile
            // the roster it carries, missed peer-joined/left self-correct.
            // A digest's re-adoption, handed back with the store read it
            // waited for (held_reads.rs); the prune was applied with it. Only
            // the loop makes one: a digest from the server never has a view.
            Ev::Synced(v) if conn.store_view().is_some() => {
                let channel_peers = v[held_reads::DIGEST_ADOPT].as_array().cloned().unwrap_or_default();
                for p in &channel_peers {
                    if host.is_self_uid(&conn.my_uid, p["uid"].as_str()) {
                        continue;
                    }
                    if let Some((name, secret)) = devices.iter().find(|(_, s)| {
                        host.channel_of(s) == p["channel"].as_str().unwrap_or_default()
                    }) {
                        let pid = p["id"].as_str().unwrap_or_default().to_string();
                        let (name, secret) = (name.clone(), secret.clone());
                        conn.start_direct(&pid, &name, &secret).await;
                        // Channel-digest recovery remains intentionally outside
                        // the room give-up suppression scope.
                        let r = conn.maybe_adopt(p, true).await;
                        peer_step(daemon, &pid, "channel-digest adoption", r, log.as_ref())?;
                        if let Some(l) = conn.link_mut(&pid) {
                            l.expected_secret = Some((name, secret));
                        }
                    } else if let Some(uk) = host.user_key() {
                        let enroll_channel =
                            ports.identity.enroll_channel(&uk.public_key_bytes());
                        if p["channel"].as_str() == Some(enroll_channel.as_str()) {
                            let r = conn.maybe_adopt(p, true).await;
                            let pid = p["id"].as_str().unwrap_or_default();
                            peer_step(
                                daemon,
                                pid,
                                "enrollment-digest adoption",
                                r,
                                log.as_ref(),
                            )?;
                        }
                    }
                }
            }
            Ev::Synced(v) => {
                let synced = sess.on_synced(&v);
                // The server's channel cap truncated what we sent: the session
                // stays unconfirmed (slow re-sync) and this must be seen, since
                // a cut enrollment channel means no device can enroll.
                if let Some(w) = sess.take_channel_warning() {
                    log.critical(&format!(
                        "  {} {}",
                        log.paint(Tone::Warn, log.glyph_warn()),
                        log.paint(Tone::Warn, &w)
                    ));
                }
                if let Some(roster) = synced {
                    // Take the flag before any reconcile work: exactly the first
                    // digest on a fresh signaling sid is exempt from absence
                    // counting (adoption below still runs, so a new sid is
                    // picked up immediately).
                    let digest_fresh = std::mem::take(digest_epoch_fresh);
                    let channel_peers = roster.channel_peers;
                    let channel_present: std::collections::HashSet<String> = channel_peers
                        .iter()
                        .filter_map(|p| p["id"].as_str().map(String::from))
                        .collect();
                    // Channel subscriptions are independent of room membership.
                    // Re-adopt missed known-peer pushes and reap known links that
                    // remain absent from two consecutive channel rosters.
                    // Re-adopting dials on a held secret: checked against a
                    // store read made off the loop after this digest arrived,
                    // as the known-peer arm is (held_reads.rs). The digest's
                    // other work below needs no store read and runs now.
                    held.push(Ev::Synced(json!({ held_reads::DIGEST_ADOPT: channel_peers.clone() })));
                    start_held_read(&mut *held, &mut *read_seqs, &read_lane, &host, &ports.store, &revocation_reads, &devices, &read_losses.held);
                    // The channel surface speaks only about channel-owned
                    // links. A room-sourced link is legitimately absent from
                    // `channel_peers`; passing it here (and calling
                    // `digest_present`) cleared its room clock every digest and
                    // made its bounded grace eternal.
                    let channel_links: Vec<(String, Option<bool>)> = conn
                        .links
                        .iter()
                        .map(|(pid, link)| {
                            let channel_link = link
                                .expected_secret
                                .as_ref()
                                .map(|(_, secret)| {
                                    sess.channels
                                        .iter()
                                        .any(|ch| ch == &host.channel_of(secret))
                                })
                                .unwrap_or(false);
                            let present = channel_link.then(|| channel_present.contains(pid));
                            (pid.clone(), present)
                        })
                        .collect();
                    let mut channel_gone = Vec::new();
                    for (pid, present) in channel_links {
                        let Some(present) = present else {
                            // Not channel-owned: clear only a stale channel miss
                            // count. Its room clock belongs to the room loop and
                            // must survive this pass.
                            conn.clear_digest_absent(crate::conn::DigestSurface::Channel, &pid);
                            continue;
                        };
                        if conn.digest_note(
                            &pid,
                            crate::conn::DigestSurface::Channel,
                            present,
                            digest_fresh,
                        ) {
                            channel_gone.push(pid);
                        } else if !present && !digest_fresh {
                            log.debug(&format!(
                                "tunlion: '{}' missing from channel digest, link still live; deferring drop",
                                conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default()
                            ));
                        }
                    }
                    for pid in channel_gone {
                        let name = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                        // Drop first: its close releases a sync task parked in a write.
                        conn.drop_link(&pid);
                        sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                        // A stale duplicate of a peer that is still linked is
                        // housekeeping, not a departure: it printed "ok alpha
                        // ○ alpha left (channel digest reconcile), still listening", one
                        // peer both present and gone, with an internal reason.
                        if crate::conn::departure_is_news(
                            &name,
                            conn.links.values().map(|l| l.name.as_str()),
                        ) {
                            log.say(&conn.roster(
                                &pid,
                                "○",
                                Tone::Dim,
                                "left, still listening",
                                &name,
                            ));
                        } else {
                            log.debug(&format!("dropped a stale duplicate link to '{name}' (channel digest reconcile)"));
                        }
                    }
                    let peers = roster.peers;
                    *digest_alone = peers.is_empty();
                    let present: std::collections::HashSet<String> = peers
                        .iter()
                        .filter_map(|p| p["id"].as_str().map(String::from))
                        .collect();
                    // unknown in digest → a peer-joined we never received
                    for p in &peers {
                        let id = p["id"].as_str().unwrap_or_default();
                        if !id.is_empty() && !conn.links.contains_key(id) {
                            log.debug(&log.paint(
                                Tone::Dim,
                                "  (digest: adopting a peer we never heard join)",
                            ));
                            let r = conn.maybe_adopt_from(p, true, AdoptSource::Digest).await;
                            peer_step(daemon, id, "digest adoption", r, log.as_ref())?;
                        }
                    }
                    // known room-sourced link absent ×2 → a peer-left we
                    // never received (channel-introduced links are exempt:
                    // room-independent by design)
                    // Room surface: only room-sourced links. Channel-introduced
                    // links (pair/fleet) are room-independent and are judged by
                    // the channel loop above.
                    let room_links: Vec<(String, Option<bool>)> = conn
                        .links
                        .iter()
                        .map(|(pid, l)| {
                            // "Channel-introduced" is the property that matters
                            // here, and `expected_secret.is_some()` was only ever
                            // a PROXY for it: true while every channel link
                            // carried a pair secret. A fleet link is
                            // channel-introduced and secretless, so the proxy
                            // reads it as room-sourced, finds it absent from the
                            // room roster, and reaps it after two digest ticks.
                            // Test the property directly instead of the proxy.
                            let channel_introduced = l.expected_secret.is_some()
                                || l.lan_binding.is_some()
                                || fleet_pending.contains(pid)
                                || fleet_verified.contains(pid);
                            let present = (!channel_introduced).then(|| present.contains(pid));
                            (pid.clone(), present)
                        })
                        .collect();
                    let mut gone: Vec<String> = Vec::new();
                    for (pid, present) in room_links {
                        let Some(present) = present else {
                            // Not room-owned: only a stale room count may be
                            // cleared, never the channel surface's clock.
                            conn.clear_digest_absent(crate::conn::DigestSurface::Room, &pid);
                            continue;
                        };
                        if conn.digest_note(
                            &pid,
                            crate::conn::DigestSurface::Room,
                            present,
                            digest_fresh,
                        ) {
                            gone.push(pid);
                        } else if !present && !digest_fresh {
                            log.debug(&format!(
                                "tunlion: '{}' missing from room digest, link still live; deferring drop",
                                conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default()
                            ));
                        }
                    }
                    for pid in gone {
                        let name = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                        // Drop first: its close releases a sync task parked in a write.
                        conn.drop_link(&pid);
                        sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                        // A stale duplicate of a peer that is still linked is
                        // housekeeping, not a departure: it printed "ok alpha
                        // ○ alpha left (digest reconcile), still listening", one
                        // peer both present and gone, with an internal reason.
                        if crate::conn::departure_is_news(
                            &name,
                            conn.links.values().map(|l| l.name.as_str()),
                        ) {
                            log.say(&conn.roster(
                                &pid,
                                "○",
                                Tone::Dim,
                                "left, still listening",
                                &name,
                            ));
                        } else {
                            log.debug(&format!(
                                "dropped a stale duplicate link to '{name}' (digest reconcile)"
                            ));
                        }
                    }
                    // The roster itself: a sid absent from two digests is gone
                    // even when its known-peer-left was lost.
                    conn.prune_roster_absent(&channel_present, &present);
                }
            }
            // C29: a code minted in-session (`pair` typed into up).
            Ev::PairCode(v) => {
                let c = v["code"].as_str().unwrap_or("?");
                conn.present.clipboard(c);
                log.say("");
                log.say(&format!(
                    "      {}",
                    log.paint(Tone::Brand, &c.to_uppercase())
                ));
                log.say("");
                log.say(&log.paint(
                    Tone::Dim,
                    "  say it aloud; they type it in the web app or `tunlion join <code>` / one claim / 10 min",
                ));
            }
            Ev::PairUsed(_) => {
                log.say(&log.paint(Tone::Dim, "  code claimed, connecting..."));
            }
            Ev::PairError(v) => {
                let why = v["error"].as_str().unwrap_or("?").to_string();
                // The server distinguishes (additively) a dead creator from a
                // typo'd/expired code, say the actionable thing for each.
                let hint = match v["why"].as_str() {
                    Some("sender-gone") => {
                        "the sender who made that code already left, ask them for a fresh one"
                            .to_string()
                    }
                    _ => format!("{why}, codes burn after one use and expire after 10 min"),
                };
                if code.is_some() && conn.links.is_empty() && st.completed == 0 {
                    // started WITH a code that failed: nothing else to do
                    bail!("code rejected: {hint}");
                }
                // a TYPED claim failing must not kill a listening session
                *paired = false;
                *claim_in_flight = false;
                // Listening again: assert the room released for the claim.
                sess.resume_room(claim_held_room.take());
                log.say(&format!(
                    "  {} code rejected: {hint}; still listening",
                    log.paint(Tone::Err, log.glyph_err()),
                ));
            }
            Ev::Welcome(v) => {
                if let Some(id) = v["id"].as_str() {
                    conn.my_id = id.to_string();
                }
                // P5 (GAP-6): a fresh welcome (signaling reconnect) may mean the
                // network just changed under us, re-probe relay-committed peers for
                // a direct path immediately instead of waiting out the backoff.
                conn.reprobe_on_network_event();
                if let Some(peers) = v["peers"].as_array() {
                    for p in peers {
                        let r = conn.maybe_adopt(p, true).await;
                        let pid = p["id"].as_str().unwrap_or_default();
                        peer_step(daemon, pid, "welcome adoption", r, log.as_ref())?;
                    }
                }
                // C30 (dissolves the C28 belt): a welcome means a fresh sid,
                // everything sid-keyed (subscriptions, lease) died with the
                // old one. Invalidate; the next tick re-asserts everything.
                // The digest window also restarts: the first Synced on this
                // sid cannot prove absence while the peer re-subscribes.
                sess.invalidate();
                *digest_epoch_fresh = true;
                conn.reset_digest_reconcile();
            }
            Ev::KnownPeer(v) => {
                // Test-only raw offer-first gate: do not let the announcer's
                // KnownPeer create/adopt a link ahead of the browser's SDP.
                if crate::test_hooks::suppress_known_peer() {
                    return Ok(Step::NextPass);
                }
                if host.is_self_uid(&conn.my_uid, v["uid"].as_str()) {
                    return Ok(Step::NextPass); // our own sender/daemon shares these channels
                }
                // A code receive dials only the code's holder (see code_only).
                if code_only {
                    return Ok(Step::NextPass);
                }
                // Dialing on a held secret is admitting it (a direct link is born
                // trusted on that MAC), so match against the store as it is NOW,
                // not as it was at start: a forgotten device must not be dialed.
                // The read is made off the loop after this event arrived, and
                // its prune applied before the event is handed back here
                // (held_reads.rs); `Conn` answers from the same read.
                if conn.store_view().is_none() {
                    let gone = ports.daemon.prune_to_store(&mut *devices);
                    if !gone.is_empty() {
                        revoked_secrets.extend(gone);
                        *revocation_sweep_now = true;
                    }
                }
                if let Some((n, sec)) = devices
                    .iter()
                    .find(|(_, s)| host.channel_of(s) == v["channel"].as_str().unwrap_or(""))
                {
                    let pid = v["id"].as_str().unwrap_or_default().to_string();
                    // WARM-HOLD: a known peer just came online. Under auto-warm, adopt it
                    // into the auto tier NOW (don't wait up to 10s for the tick) and clear
                    // any dormancy/backoff so the reconnect loop owns it from t=0. The
                    // start_direct/maybe_adopt below already dial immediately; this makes
                    // warm-hold RETRY if that first dial fails or the link later drops.
                    // Do NOT add to recent-LRU (that's for ACTUAL use only).
                    let auto_warm = l3.is_some() || host.settings_get_bool("auto-warm");
                    if auto_warm {
                        conn.warm_hold.auto.insert(n.clone());
                    }
                    if conn.warm_hold.should_connect(n) {
                        conn.warm_hold.resume(n);
                        // Pull the next warm tick forward: the event loop wakes at least every
                        // 2s (next_ev timeout, :8957-8960), so a failed eager dial is retried
                        // within ~2s instead of ~10s.
                        *last_warm_hold_tick = Instant::now()
                            .checked_sub(Duration::from_secs(10))
                            .unwrap_or_else(Instant::now);
                    }
                    // Only announce a FRESH connect. The server re-pushes the
                    // known-peer roster on every (re)subscribe and C30 sync tick, so
                    // a peer we already hold a link to (or are already dialing) would
                    // otherwise reprint "appeared, connecting" on a loop, reading
                    // like a flap even though `start_direct` below no-ops for an
                    // existing link (start_direct_inner early-return). A real
                    // reconnect removes the link first, so it still announces.
                    let fresh =
                        !conn.links.contains_key(&pid) && !conn.direct_pending.contains_key(&pid);
                    // Also re-announce if the existing link's transport is dead
                    let link_dead = conn
                        .links
                        .get(&pid)
                        .and_then(|l| l.transport.as_ref())
                        .map(|t| t.is_dead())
                        .unwrap_or(false);
                    if fresh || link_dead {
                        log.say_folded(&format!("known device '{n}' appeared, connecting"));
                        // NOT a sighting. This is the server's roster, which it
                        // re-pushes on every (re)subscribe and sync tick, and
                        // which can still carry a session the device no longer
                        // has (a reset device, a killed daemon not yet timed
                        // out). Touching lastSeen here kept a wiped device at
                        // "last seen just now" while `add`, reading the same
                        // record a minute later, said "1m ago". lastSeen moves
                        // only on a link whose peer is demonstrably present
                        // (daemon_ctl::peer_present, the liveness observation).
                    } else {
                        log.trace(&format!(
                            "known device '{n}' re-announced (link already up)"
                        ));
                    }
                    // rung-1: known device = both CLIs; try direct QUIC first.
                    let (n, sec) = (n.clone(), sec.clone());
                    conn.start_direct(&pid, &n, &sec).await;
                    let r = conn.maybe_adopt(&v, true).await;
                    peer_step(daemon, &pid, "known-device adoption", r, log.as_ref())?;
                    if let Some(l) = conn.link_mut(&pid) {
                        l.expected_secret = Some((n.clone(), sec.clone()));
                    }
                } else if v["channel"].as_str().is_some_and(|c| {
                    forgotten_channels.contains(c)
                        || revoked_secrets.iter().any(|s| host.channel_of(s) == c)
                }) {
                    // A device forgotten here, dialing the meeting place it still
                    // finds us on: tell it, rather than leave it waiting.
                    //
                    // A stale link for that peer must NOT swallow the answer:
                    // the peer is waiting for it, and the truth does not change
                    // because we still hold a link to it.
                    if let Some(pid) = v["id"].as_str().filter(|p| !p.is_empty()) {
                        let has_link = conn.links.contains_key(pid);
                        if refuse_forgotten_dial(false, has_link, true) {
                            refuse_unrecognized_dial(&sio, pid, log.as_ref()).await;
                        }
                    }
                } else if let Some((sec, broker)) =
                    brokered.get(v["channel"].as_str().unwrap_or("")).cloned()
                {
                    // A meeting place opened by a sibling revoked since is closed,
                    // not honoured (the sweep also drops it from `brokered`).
                    if ports.identity.device_cert_revoked(&broker.device_pub) {
                        log.debug("brokered meeting place refused: its broker is revoked");
                        *revocation_sweep_now = true;
                        return Ok(Step::NextPass);
                    }
                    // A peer arrived on a meeting place we were TOLD about over a
                    // certificate-verified link. Exactly one other party is
                    // expected here, and the brokered secret proves it the same
                    // way a pair secret proves a paired device, so this joins the
                    // ordinary known-device path rather than the fleet one.
                    //
                    // That is the whole point of brokering: the one-shot never has
                    // to work out which of several siblings is the target, because
                    // only the target was ever given the address.
                    let pid = v["id"].as_str().unwrap_or_default().to_string();
                    if pid.is_empty() {
                        return Ok(Step::NextPass);
                    }
                    // Dialed (and so filed) under the BROKER's proven name, never
                    // the name this peer announces: a one-shot that called itself
                    // after a device holding grants used to be filed as that
                    // device (revocation_live::brokered_dial_name).
                    let name = crate::recv::revocation::brokered_dial_name(&broker);
                    brokered_pids.insert(pid.clone(), broker.clone());
                    conn.start_direct(&pid, &name, &sec).await;
                    let r = conn.maybe_adopt(&v, true).await;
                    peer_step(daemon, &pid, "brokered adoption", r, log.as_ref())?;
                    if let Some(l) = conn.link_mut(&pid) {
                        l.expected_secret = Some((name, sec));
                        if l.transport.is_some() {
                            crate::recv::revocation::bind_brokered_link(l, &broker);
                        }
                    }
                } else if fleet_presence_allowed(
                    ports
                        .identity
                        .is_fleet_channel(v["channel"].as_str().unwrap_or("")),
                ) {
                    // Fleet auto-mesh: a device is present on our fleet meeting
                    // point. We hold NO pair secret for it, so this is the
                    // secretless presence path (same shape as the enrollment
                    // channel below): dial now, prove identity with the
                    // certificate once the link is up. Until `fleet-hello`
                    // verifies, the link is in `fleet_pending` and authorizes
                    // nothing.
                    let pid = v["id"].as_str().unwrap_or_default().to_string();
                    if !pid.is_empty() && !fleet_verified.contains(&pid) {
                        fleet_pending.insert(pid.clone());
                    }
                    // Dial direct-QUIC keyed by the fleet secret. It must be
                    // direct, not the WebRTC fallback: only a direct link exposes
                    // an RFC-5705 channel binding, and fleet-hello is bound to it
                    // (net.rs channel_binding() returns None). And both ends are
                    // daemons, so without an explicit dial nobody connects at all
                    // (maybe_adopt only prepares to ACCEPT).
                    // GLARE: both ends see each other on the fleet channel, so
                    // both would dial, collide, and supersede each other forever.
                    // Measured before this guard: 1 verify, 10 drops, never
                    // settling, which reads downstream as "peer unreachable" while
                    // a link is visibly present. Pick ONE dialer deterministically;
                    // both sides run the same comparison and get opposite answers,
                    // so exactly one dials and the other accepts.
                    if conn.my_id < pid {
                        if let Some(rv) = ports.identity.fleet_rv() {
                            // Bounded: one arm per peer per window. The roster
                            // is re-pushed on every sync tick, and each arm
                            // starts a direct attempt that can be retired into
                            // the bounded retirement drain.
                            let now = Instant::now();
                            if fleet_arm_blocked_by_pair_link(&conn, &pid, &devices) {
                                log.debug(&format!(
                                    "fleet: arm for {pid} skipped, it is a live pair link"
                                ));
                            } else if fleet_arm_allowed(
                                fleet_arm_at.get(&pid).copied(),
                                now,
                                FLEET_ARM_COOLDOWN,
                            ) {
                                fleet_arm_at.insert(pid.clone(), now);
                                conn.start_direct_fleet(&pid, &rv).await;
                            } else {
                                log.debug(&format!(
                                    "fleet: arm for {pid} skipped, armed recently"
                                ));
                            }
                        }
                    }
                    let r = conn.maybe_adopt(&v, true).await;
                    peer_step(daemon, &pid, "fleet adoption", r, log.as_ref())?;
                } else if let Some(uk) = host.user_key() {
                    // Enrollment channel: an ephemeral device appeared on
                    // enroll_channel(own_owner_pub). Dial it (channel-presence
                    // path, no room-join) so the auth-key handshake can run.
                    let ek = ports.identity.enroll_channel(&uk.public_key_bytes());
                    if v["channel"].as_str() == Some(&ek) {
                        let pid = v["id"].as_str().unwrap_or_default().to_string();
                        if !conn.links.contains_key(&pid) && !conn.direct_pending.contains_key(&pid)
                        {
                            log.debug("enrollment peer appeared on channel, dialing");
                        }
                        let r = conn.maybe_adopt(&v, true).await;
                        peer_step(daemon, &pid, "enrollment adoption", r, log.as_ref())?;
                    }
                }
            }
            Ev::PeerJoined(v) => {
                let had_partials = !st.by_sid.is_empty();
                let r = conn.maybe_adopt(&v, true).await;
                let pid = v["id"].as_str().unwrap_or_default();
                let now_active = peer_step(daemon, pid, "peer-joined adoption", r, log.as_ref())?;
                if now_active.unwrap_or(false) && had_partials {
                    // Stale per-link sid routing dies with the old link; the
                    // .part files live on and the sender's resume re-offers.
                    st.park_all(&host);
                }
            }
            Ev::Signal(v) => {
                if conn.stage_signal(&v) { return Ok(Step::NextPass); }
                let from = v["from"].as_str().unwrap_or_default().to_string();
                let data = v["data"].clone();
                // A browser's PeerLink sends its transport hint BEFORE any SDP.
                // Apply it here, in the same ordered signal path as the offer,
                // so the direct-QUIC wait is cancelled and the WebRTC responder
                // is built immediately instead of after DIRECT_BUDGET.
                if data["type"].as_str() == Some("transport-hint") {
                    conn.accept_transport_hint(&from, &data).await;
                    return Ok(Step::NextPass);
                }
                // rung-1: a relayed transport-offer carries the peer's direct
                // candidates, start the simultaneous-open + auth race.
                if data["type"].as_str() == Some("transport-offer") {
                    let cands: Vec<String> = data["addrs"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    let srflx = data["srflx"].as_str().map(String::from);
                    // #237: peer's server-asserted candidate + protocol version
                    // (see the send-side handler; absent `proto` means older build).
                    let peer_server_public = data["server_public"].as_str().map(String::from);
                    let peer_proto = data["proto"].as_u64().unwrap_or(1).clamp(1, 255) as u8;
                    // If we're on the code path and this peer hasn't authenticated yet,
                    // buffer the transport-offer until PAKE completes. Otherwise
                    // on_transport_offer would find no DirectPending (no secret) and
                    // silently drop the offer, causing the QUIC race to fail.
                    if recv_code_path && !*recv_pake_done {
                        recv_pending_direct
                            .insert(from.clone(), (cands, srflx, peer_server_public, peer_proto));
                        log.debug(&format!("buffering pre-auth transport-offer from {from}"));
                        return Ok(Step::NextPass);
                    }
                    if data["probe"].as_bool() == Some(true) {
                        conn.answer_upgrade_probe(&from).await;
                    }
                    // A dial on the meeting place of a device forgotten here: it
                    // can never be matched, so refuse it now, by name.
                    //
                    // The answer is owed REGARDLESS of the link we still hold
                    // for that peer: a stale link used to suppress it, so the
                    // peer waited out its whole window for an answer that was
                    // already true. Only a live direct pending suppresses it:
                    // that means we are dialing this peer right now, on the same
                    // credential, so the offer is part of our own race.
                    if refuse_forgotten_dial(
                        conn.direct_pending.contains_key(&from),
                        conn.links.contains_key(&from),
                        data["ch"].as_str().is_some_and(|c| {
                            forgotten_channels.contains(c)
                                || revoked_secrets.iter().any(|s| host.channel_of(s) == c)
                        }),
                    ) {
                        refuse_unrecognized_dial(&sio, &from, log.as_ref()).await;
                        return Ok(Step::NextPass);
                    }
                    // Bug 2: the sender re-dialed after mid-transfer death.
                    // If we don't have a DirectPending, buffer the offer and
                    // replay it once start_direct creates one (same pattern as
                    // Bug 1's pre-PAKE buffer). Without this, on_transport_offer
                    // finds no pending and silently drops the offer.
                    if conn.direct_pending.contains_key(&from) {
                        conn.on_transport_offer(
                            &from,
                            cands,
                            srflx,
                            peer_server_public,
                            peer_proto,
                        );
                    } else {
                        // Also try to re-arm direct proactively: if we still
                        // know this peer's (name,secret), create the pending
                        // now so the buffered offer is replayed immediately.
                        let known = host.devices_load().into_iter().find(|(n, _)| {
                            conn.links.get(&from).map(|l| l.name == *n).unwrap_or(false)
                        });
                        // The re-arm below can take this peer's arm slot and
                        // still start nothing: `start_direct` declines a peer it
                        // already holds a live transport to. A one-shot fleet
                        // dialer that this device knows by a paired name (the
                        // owner, for a device it enrolled) has exactly that, a
                        // WebRTC link, so the answer just below then read the
                        // slot as taken and the dialer waited out its candidate
                        // bound. An arm that armed nothing does not spend it.
                        let mut rearm_armed_nothing = false;
                        if let Some((name, secret)) = known {
                            // Bounded like the fleet arms: this offer site
                            // fires on every transport-offer the peer sends.
                            let now = Instant::now();
                            if fleet_arm_allowed(
                                fleet_arm_at.get(&from).copied(),
                                now,
                                FLEET_ARM_COOLDOWN,
                            ) {
                                fleet_arm_at.insert(from.clone(), now);
                                conn.start_direct(&from, &name, &secret).await;
                                rearm_armed_nothing = !conn.direct_pending.contains_key(&from);
                            } else {
                                log.debug(&format!(
                                    "fleet: re-arm for {from} skipped, armed recently"
                                ));
                            }
                        }
                        // A one-shot dialer on our FLEET channel (`tunlion
                        // shell/exec/reach <sibling>` from a device with no daemon
                        // broker, e.g. Windows). Daemons pick ONE dialer by sid
                        // (the fleet adoption arm), so when our sid is the higher
                        // one we never armed a pending for it and its offer sat
                        // here forever: it then had only a WebRTC link, which
                        // cannot carry the certificate proof, and reported "can't
                        // reach". A one-shot never dials on presence, only answers
                        // offers, so answering it cannot glare. Its offer is the
                        // one without `ch` (every daemon offer names its meeting
                        // place, conn.rs start_direct_inner). The link it gets is
                        // fleet-pending and authorizes nothing until fleet-hello
                        // verifies, exactly like a daemon's.
                        if !conn.direct_pending.contains_key(&from)
                            && fleet_pending.contains(&from)
                            && data["ch"].is_null()
                        {
                            if let Some(rv) = ports.identity.fleet_rv() {
                                // Bounded like the other arms, and it must not
                                // take over a live pair link.
                                let now = Instant::now();
                                if fleet_arm_blocked_by_pair_link(&conn, &from, &host.devices_load()) {
                                    log.debug(&format!(
                                        "fleet: answer for {from} skipped, it is a live pair link"
                                    ));
                                } else if rearm_armed_nothing
                                    || fleet_arm_allowed(
                                        fleet_arm_at.get(&from).copied(),
                                        now,
                                        FLEET_ARM_COOLDOWN,
                                    )
                                {
                                    fleet_arm_at.insert(from.clone(), now);
                                    log.debug(&format!(
                                        "fleet: answering a one-shot dialer's transport-offer from {from}"
                                    ));
                                    conn.start_direct_fleet(&from, &rv).await;
                                } else {
                                    log.debug(&format!(
                                        "fleet: answer for {from} skipped, armed recently"
                                    ));
                                }
                            }
                        }
                        // A daemon sibling re-dialing on our FLEET channel while
                        // we already hold a link to it (the WebRTC fallback).
                        // Neither branch above matches it (its offer names the
                        // fleet channel and the link carries no pair secret), so
                        // its offers were buffered forever and the direct path
                        // never armed. Arm exactly one fleet pending for this
                        // offer when the link is fleet-shaped; the offer is fed
                        // into it just below. A repeat offer then finds the
                        // pending and feeds it instead of arming another.
                        if !conn.direct_pending.contains_key(&from) && cfg!(feature = "fleet") {
                            if let Some(rv) = ports.identity.fleet_rv() {
                                let fleet_ch = host.channel_of(&rv);
                                // `fleet_pending` is the evidence: this peer was
                                // seen on the fleet channel, which is derived
                                // from the fleet secret, so the offer below can
                                // only be the fleet relationship. Arming the
                                // direct grants nothing: the link stays
                                // fleet-pending until the certificate hello
                                // verifies, and that is where a revoked peer is
                                // refused.
                                let action = linked_fleet_offer_action(
                                    conn.links.contains_key(&from),
                                    conn.direct_pending.contains_key(&from),
                                    data["ch"].as_str(),
                                    Some(fleet_ch.as_str()),
                                    crate::recv::fleet::shaped_link(&conn, &from, Some(rv.as_str())),
                                    fleet_pending.contains(&from),
                                    conn.my_id.as_str(),
                                    from.as_str(),
                                );
                                if matches!(
                                    action,
                                    LinkedFleetOffer::ArmDial | LinkedFleetOffer::ArmAnswer
                                ) {
                                    // Bounded: one arm per peer per window. The
                                    // sibling re-offers every ~1.2 s, and each
                                    // arm starts a direct attempt that can be
                                    // retired into the bounded retirement
                                    // drain, which then refuses EVERY direct
                                    // attempt for the whole session. A live
                                    // pair link is left alone: the fleet
                                    // relationship must not replace it.
                                    let now = Instant::now();
                                    if fleet_arm_blocked_by_pair_link(&conn, &from, &host.devices_load()) {
                                        log.debug(&format!(
                                            "fleet: arm for {from} skipped, it is a live pair link"
                                        ));
                                    } else if fleet_arm_allowed(
                                        fleet_arm_at.get(&from).copied(),
                                        now,
                                        FLEET_ARM_COOLDOWN,
                                    ) {
                                        fleet_arm_at.insert(from.clone(), now);
                                        log.debug(&format!(
                                            "fleet: arming direct for linked sibling {from}'s transport-offer ({})",
                                            if action == LinkedFleetOffer::ArmDial {
                                                "dialer"
                                            } else {
                                                "answer"
                                            }
                                        ));
                                        conn.start_direct_fleet(&from, &rv).await;
                                    } else {
                                        log.debug(&format!(
                                            "fleet: arm for {from} skipped, armed recently"
                                        ));
                                    }
                                }
                            }
                        }
                        if conn.direct_pending.contains_key(&from) {
                            // Re-arm succeeded — process the offer now.
                            conn.on_transport_offer(
                                &from,
                                cands,
                                srflx,
                                peer_server_public,
                                peer_proto,
                            );
                        } else {
                            conn.buffer_offer(
                                &from,
                                (
                                    cands,
                                    srflx,
                                    peer_server_public,
                                    peer_proto,
                                    data["ch"].as_str().map(String::from),
                                ),
                            );
                            log.debug(&format!(
                                "buffering re-dial transport-offer from {from} (no pending yet)"
                            ));
                        }
                    }
                    return Ok(Step::NextPass);
                }
                // L1-a: PAKE messages ride the opaque `signal` relay. Route them
                // into THAT `from` peer's own ephemeral ceremony (recv code path).
                // On confirm the secret is agreed; that peer becomes the
                // authenticated sender and we DISCARD the secret. A failed/aborted
                // ceremony drops ONLY that candidate (a decoy / wrong-words peer),
                // it never bails the receive: the real sender's ceremony is
                // independent and still live.
                if recv_code_path
                    && matches!(
                        data["type"].as_str(),
                        Some("pake-msg") | Some("pake-confirm")
                    )
                {
                    // Already authenticated a sender? Ignore stray PAKE traffic
                    // from anyone else, including a late decoy. The sender itself
                    // re-sends its confirmation until it hears ours, so a copy
                    // from it means ours was lost: answer it, change nothing.
                    if *recv_pake_done {
                        let fps = match conn.link(&from) {
                            Some(l) => match &l.peer {
                                Some(p) => p.fingerprints().await,
                                None => None,
                            },
                            None => None,
                        };
                        let fp_ref = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                        if let Some(cer) = st.recv_cers.get_mut(&from) {
                            if let PakeInbound::Reply(reply) = cer.on_signal(&data, fp_ref) {
                                sio.emit("signal", json!({ "to": from, "data": reply }))
                                    .await
                                    .ok();
                            }
                        }
                        return Ok(Step::NextPass);
                    }
                    // A sender of ANOTHER code on the same device shares this
                    // room and may run its ceremony at us. It names its own
                    // nameplate: not ours to run, and not a reason to fail.
                    // Any PAKE traffic still proves that peer is a current build.
                    *recv_pake_heard = true;
                    let ours_np = recv_pake_template
                        .as_ref()
                        .map(|(_, np)| np.as_str())
                        .unwrap_or("");
                    if crate::recv::ceremony::addressed_to(&data, ours_np) == Some(false) {
                        st.recv_cers.remove(&from);
                        st.recv_deadlines.remove(&from);
                        st.recv_pending_offers.remove(&from);
                        recv_pending_direct.remove(&from);
                        log.debug(&format!(
                            "recv: {from} runs another code's ceremony; not our sender"
                        ));
                        return Ok(Step::NextPass);
                    }
                    // Mint this peer's ceremony on first sight (bounded), or route
                    // into its existing one. If the peer was already dropped (budget
                    // expired) or we are at the candidate cap, ignore its traffic.
                    if !st.recv_cers.contains_key(&from) {
                        if st.recv_cers.len() >= RECV_MAX_CANDIDATES {
                            log.debug("recv: candidate cap reached, ignoring extra peer's PAKE");
                            return Ok(Step::NextPass);
                        }
                        if let Some((pw, np)) = &recv_pake_template {
                            st.recv_cers.insert(
                                from.clone(),
                                Ceremony::new(
                                    pw,
                                    np,
                                    crate::recv::ceremony::pair_v2_caps(),
                                    filament_id::IntroScope::Device.to_byte(),
                                ),
                            );
                            st.recv_deadlines
                                .entry(from.clone())
                                .or_insert_with(|| Instant::now() + recv_pake_budget);
                            recv_pake_overall_deadline
                                .get_or_insert_with(|| Instant::now() + recv_pake_budget);
                        }
                    }
                    let fps = match conn.link(&from) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    let fp_ref = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                    // Extract secret first to avoid borrow checker issues with clear() and start_direct
                    let mut secret_opt: Option<String> = None;
                    let mut is_abort = false;
                    let mut abort_why = String::new();
                    let mut peer_direct = false;
                    let mut peer_handoff = false;
                    if let Some(cer) = st.recv_cers.get_mut(&from) {
                        match cer.on_signal(&data, fp_ref) {
                            PakeInbound::Consumed => {
                                secret_opt = cer.secret().cloned();
                                peer_direct = cer.peer_supports_direct();
                                peer_handoff = cer.peer_supports_handoff();
                            }
                            PakeInbound::Abort(why) => {
                                is_abort = true;
                                abort_why = why;
                            }
                            PakeInbound::Ignored => {}
                            PakeInbound::Reply(reply) => {
                                sio.emit("signal", json!({ "to": from, "data": reply }))
                                    .await
                                    .ok();
                            }
                        }
                    }
                    if let Some(sec) = secret_opt {
                        // This peer authenticated. Record it as THE sender, and
                        // keep only its ceremony: it answers the sender's re-sent
                        // confirmation should ours have been lost.
                        *recv_pake_done = true;
                        st.recv_cers.retain(|pid, _| pid == &from);
                        st.recv_deadlines.clear();
                        // The confirmed session: this exact sid and the DTLS
                        // fingerprint pair the confirmation MAC bound. Every
                        // code-receive decision is checked against it.
                        let confirmed_fps = st
                            .recv_cers
                            .get(&from)
                            .and_then(|c| c.confirmed_fingerprints())
                            .map(|(mine, theirs)| (mine.to_string(), theirs.to_string()));
                        // The progression block stops once a sender is settled, and
                        // its confirmation can verify here before ours went out.
                        if let Some((my_fp, their_fp)) = fp_ref {
                            let ours = st
                                .recv_cers
                                .get_mut(&from)
                                .and_then(|c| c.take_confirm_payload(my_fp, their_fp));
                            if let Some(data) = ours {
                                sio.emit("signal", json!({ "to": from, "data": data }))
                                    .await
                                    .ok();
                            }
                        }
                        log.say(&log.paint(Tone::Dim, "  authenticated, receiving"));
                        // Make-before-break: race direct QUIC beside the WebRTC
                        // link, which keeps receiving; the sender leads the
                        // move to QUIC at a frame boundary if it wins. A
                        // browser sender cannot take direct QUIC at all.
                        let promo = if peer_direct {
                            conn.start_direct_promote(
                                &from,
                                &from,
                                &sec,
                                crate::conn::PromoteRole::Follow,
                                peer_handoff,
                            )
                            .await
                        } else {
                            crate::conn::Promotion::Retained
                        };
                        conn.bind_active(&from);
                        match &confirmed_fps {
                            Some((mine, theirs)) => {
                                conn.bind_code_session(&from, (mine.as_str(), theirs.as_str()), &sec)
                            }
                            None => log.debug(
                                "recv: confirmed ceremony carries no fingerprint pair; no code authority",
                            ),
                        }
                        // A retained link is unannounced here too, and this loop's
                        // ChannelReady arm sends `caps` and the signed L3 announce,
                        // which a peer on a retained link would otherwise never get.
                        conn.rearm_channel_ready(&from, promo);
                        // #161 (WebRTC/relay path): issue the possession challenge
                        // now that this peer authenticated. The transfer starts on
                        // the retained WebRTC link, which has no pair-proof for a
                        // fresh code peer (no stored secret) and no DirectReady, so
                        // without this its identity never resolves and revocation
                        // cannot bind. If the promotion later hands over to direct,
                        // DirectReady resolves it again on the new link; the helper
                        // is idempotent with that site.
                        if recv_code_path {
                            if let Some(l) = conn.link_mut(&from) {
                                crate::identity::resolve_peer_identity(l);
                            }
                            let (idev_known, proven) = conn
                                .link(&from)
                                .map(|l| {
                                    (
                                        l.identity_device_pub.is_some(),
                                        l.identity_binding == cap::BindingStrength::Proven,
                                    )
                                })
                                .unwrap_or((false, false));
                            if !proven && !idev_known {
                                if let Some(t) = conn.transport_of(&from) {
                                    ports
                                        .identity
                                        .issue_proven_challenge_and_hold(
                                            &conn,
                                            &from,
                                            &t,
                                            &st.pending_proven,
                                            &mut *identity_nonces,
                                        )
                                        .await;
                                }
                            }
                        }
                        // Replay any buffered transport-offer that arrived before PAKE
                        // (now that start_direct created a DirectPending with the secret)
                        if let Some((cands, srflx, server_public, proto)) =
                            recv_pending_direct.remove(&from)
                        {
                            conn.on_transport_offer(&from, cands, srflx, server_public, proto);
                        }
                        recv_pending_direct.clear();
                        // Replay any buffered file offers from this peer
                        let buffered = st.recv_pending_offers.remove(&from);
                        st.recv_pending_offers.clear();
                        if let Some(offer) = buffered {
                            let _ = tx.send(offer.into_event(&from));
                        }
                        return Ok(Step::NextPass);
                    }
                    if is_abort {
                        st.recv_cers.remove(&from);
                        st.recv_deadlines.remove(&from);
                        st.recv_pending_offers.remove(&from);
                        recv_pending_direct.remove(&from);
                        log.debug(&format!(
                            "recv: candidate {from} refused ({abort_why}), dropped"
                        ));
                    }
                    return Ok(Step::NextPass);
                }
                // C18: an offer from an unlinked roster peer creates a polite
                // responder link (browsers mesh-dial everyone, fix #7 rules).
                // A responder that could not be built (or a peer announcing a
                // malformed uid) gets no signal applied; the daemon carries on.
                let r = conn.ensure_responder(&from, &data).await;
                if peer_step(daemon, &from, "responder", r, log.as_ref())?.is_none() {
                    return Ok(Step::NextPass);
                }
                // Stage into a pending build, hold during a pending direct
                // attempt (the offer is sent once per connection), else apply.
                conn.deliver_sdp_signal(&v).await;
            }
            // rung-1: authenticated direct-QUIC won the race, adopt as a
            // pre-trusted Link, then funnel into the normal ChannelReady handler.
            Ev::Lan(e) => match e {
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
                            );
                            store_lane.run(async move {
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
            },
            Ev::DirectReady(pid, t, route) => {
                let named_before = conn.link(&pid).and_then(|l| l.verified_name.clone());
                let verdict = conn.adopt_direct(&pid, t.clone(), route);
                let tkey = match verdict {
                    crate::conn::DirectAdoption::Adopted { tkey, .. } => tkey,
                    _ => return Ok(Step::NextPass),
                };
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
                let cap_authoritative = match &view {
                    Some(v) => v.cap_authoritative,
                    None => host.cap_authoritative(),
                };
                let (idev_known, proven) = conn
                    .link(&pid)
                    .map(|l| {
                        (
                            l.identity_device_pub.is_some(),
                            l.identity_binding == cap::BindingStrength::Proven,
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
                let needs_challenge = if cap_authoritative {
                    (idev_known && !proven) || (!idev_known && consent_identity)
                } else {
                    consent_identity && !idev_known
                };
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
                    if cap_authoritative {
                        log.say(&format!(
                            "  identity challenge sent to {pid}, holding until Proven or timeout"
                        ));
                        // DirectReady-specific release policy: HOLD ChannelReady (do not
                        // emit it here) and RE-EMIT it when the 3s hold expires, so a
                        // direct link's gates never observe Inferred at all.
                        let hold_t = t.clone();
                        let hold_tx = tx.clone();
                        let hold_pending = st.pending_proven.clone();
                        let hold_pid = pid.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(PROVEN_CHALLENGE_DEADLINE).await;
                            if hold_pending.lock().unwrap().contains_key(&hold_pid) {
                                hold_pending.lock().unwrap().remove(&hold_pid);
                                let _ = hold_tx.send(Ev::sourced_channel_ready(hold_pid, hold_t));
                            }
                        });
                    } else {
                        // #161 shadow mode: the typed-code path already rearmed
                        // ChannelReady at PAKE confirm. Issue the challenge for
                        // identity but do NOT hold the channel; the file-offer
                        // hold re-injects the first offer until identity settles.
                        let _ = tx.send(Ev::sourced_channel_ready(pid, t));
                    }
                } else {
                    // Keep the transport's own source on the re-emit. An
                    // unsourced ChannelReady hides which transport it belongs
                    // to, so a replacement cannot retire the previous
                    // transport's fleet nonces.
                    let _ = tx.send(Ev::sourced_channel_ready(pid, t));
                }
            }
            Ev::DirectWorkersReady(pid, workers, primary_source) => {
                if conn.accept_workers_ready(&pid, workers, primary_source) {
                    let count = conn.link(&pid).map(|l| l.workers.len()).unwrap_or(0);
                    log.debug(&format!("worker transports ready: {pid} {count} workers"));
                } else {
                    log.debug(&format!("stale worker transports refused: {pid}"));
                }
            }
            // P5 (GAP-6): relay->direct upgrade standby connected (receiver side).
            // Stash + VERIFY rather than adopt, see the send-loop twin.
            Ev::DirectUpgradeReady(pid, t, route) => {
                conn.stash_upgrade_standby(&pid, t, route);
            }
            Ev::ChannelReady(pid, t) => {
                // Continuation is bound to the code-authorized link.
                if recv_code_path
                    && *recv_pake_done
                    && conn.code_session.as_ref().is_some_and(|s| s.sid() == pid.as_str())
                {
                    admit_code_stream_event(
                        &conn,
                        &mut *code_authority_cache,
                        recv_code_path,
                        *recv_pake_done,
                        &pid,
                        &mut st.by_sid,
                        log.as_ref(),
                        CodeStreamEvent::Ready,
                    )
                    .await?;
                }
                // #39 (fleet-trust): the WebRTC/relay path's possession challenge is
                // NOT issued here. At ChannelReady on the WebRTC path, verified_name is
                // not set yet (the pair-proof round-trip sets it AFTER the channel opens),
                // so resolve_peer_identity finds no identity, needs_proven is false, and
                // the challenge would be skipped — the live rig caught exactly this. The
                // challenge for the WebRTC/relay path is issued from the pair-proof
                // handler, where verified_name is set and identity first RESOLVES on that
                // path; the DirectReady path issues at adoption (identity already resolved
                // by then). Both go through the now-idempotent issue_proven_challenge_and_hold,
                // which dedupes by a live pending_proven entry so the two sites are
                // order-independent and cannot clobber each other's nonce.
                //
                // #161 EXCEPTION (typed-code path): a fresh code peer has NO stored pair
                // secret, so pair-proof never fires and the #39 rule above would leave its
                // identity permanently unresolved on the WebRTC transport - the direct
                // path resolves it at DirectReady, the WebRTC path would never. Without
                // the challenge its cert never reaches the gate, so revocation cannot
                // bind and a revoked device's first transfer lands. The challenge is
                // issued at PAKE confirm (the peer is authenticated and its responder
                // loop is live), not here: at ChannelReady the sender is not yet ready
                // to answer, and the 3s hold would expire before it is.
                // #161 EXCEPTION (typed-code path, transport-up re-issue): a
                // fresh code peer has NO stored pair secret, so pair-proof never
                // fires and the #39 rule above would leave its identity
                // permanently unresolved on the WebRTC transport. The direct
                // path resolves it at DirectReady; the WebRTC path issues the
                // challenge at PAKE confirm. When that PAKE-confirm challenge
                // was LOST because the WebRTC transport was not yet up (the
                // direct-blocked fallback establishes the data channel AFTER
                // PAKE), this ChannelReady re-issue delivers it now that the
                // transport is genuinely ready. Gated on recv_pake_done so the
                // normal WebRTC path (ChannelReady BEFORE PAKE) never gets an
                // early challenge the sender cannot answer - only the case
                // where the channel arrived after the ceremony.
                let consent_identity = consented_identity_peer(
                    &conn,
                    &pid,
                    recv_code_path,
                    *recv_pake_done,
                    yes,
                    daemon,
                ).await;
                if consent_identity {
                    if let Some(l) = conn.link_mut(&pid) {
                        crate::identity::resolve_peer_identity(l);
                    }
                    let (idev_known, proven) = conn
                        .link(&pid)
                        .map(|l| {
                            (
                                l.identity_device_pub.is_some(),
                                l.identity_binding
                                    == filament_cap::capability::BindingStrength::Proven,
                            )
                        })
                        .unwrap_or((false, false));
                    if !proven && !idev_known {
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
                    }
                }
                // web-shell discovery: tell the peer whether this receiver offers a
                // terminal (l2_enabled = `up --shell` / TUNLION_L2). The browser
                // shows its per-device shell button ONLY when this is true; the
                // actual pty-open is still gated server-side by the cap/policy.
                // And whether this is the device's daemon: a peer daemon places
                // warm-reuse requests only on a link that says so, never on one
                // to a `shell`/`exec` client of this device (`caps_message`).
                let _ = t.send_control(&caps_message(*l2_enabled, daemon)).await;
                // Local discovery: every time a paired device links, by any
                // route, tell it every address we have, so it can find us later
                // with no server (spec section 8). Only to a proven identity.
                if let (Some(svc), true) = (conn.lan.as_ref(), conn.link(&pid).is_some_and(|l| l.trusted && l.verified_name.is_some())) {
                    let _ = t.send_control(&svc.hello_json()).await;
                }
                // L3 (serve_tun mesh): on a datagram-capable (direct) link, send a
                // SIGNED announce of our overlay address, bound to THIS link's
                // channel binding so it can't be replayed elsewhere. Both ends
                // announce on their own ChannelReady, so each learns the other.
                // Also replay any announce that arrived BEFORE this transport was
                // installed (fix #3), now that the link can carry datagrams.
                // Fleet auto-mesh: this link came off the fleet channel, so there
                // is no pair secret to prove. Present the owner-signed certificate
                // bound to THIS link instead.
                // Send link control on the transport actually installed for this
                // link, not on the one a possibly superseded ChannelReady event
                // carried. With two transports racing for one peer id, the loser
                // can deliver this event while the winner is installed; signing
                // and sending our fleet hello down the loser made the peer never
                // receive it, while we accepted the peer's hello. That showed up
                // as a link that stays fleet-unverified on one side only.
                let t = conn.transport_of(&pid).unwrap_or(t);
                // A challenge belongs to the INSTALLED transport: its epoch is
                // the link's (generation, source), not the source of this event
                // (recv/fleet_bind.rs). A re-established transport can reuse the
                // same peer id (warm re-dial after a zombie drop); on that
                // rotation our nonce is retired (verify-only, short TTL, never
                // signed with), a fresh one is minted, and the peer's nonce is
                // dropped because it was chosen for the previous transport. An
                // event delivered by a transport that is NOT installed (a racing
                // loser) changes nothing.
                let installed = conn.link(&pid).map(|l| fleet_bind::Epoch {
                    generation: l.generation,
                    source: l.source,
                });
                let held_epoch = bind_epoch.get(&pid).copied();
                if fleet_bind::epoch_change(held_epoch, installed) == fleet_bind::EpochChange::Rotated {
                    let now = Instant::now();
                    // The binding moved: what the OLD binding proved is stale.
                    // A fleet sibling verified on it must verify again on the
                    // new one, or it stays a non-sibling forever.
                    if let Some(e) = installed {
                        fleet_standing_after_rotation(
                            &mut *fleet_standing,
                            &mut *fleet_verified,
                            &mut *fleet_pending,
                            &pid,
                            e,
                        );
                    }
                    let cleared_ours = match bind_ours.remove(&pid) {
                        Some(old) => {
                            bind_retired.entry(pid.clone()).or_default().retire(old, now);
                            true
                        }
                        None => false,
                    };
                    let cleared_theirs = bind_theirs.remove(&pid).is_some();
                    bind_challenge.remove(&pid);
                    if ports.identity.fleet_rv().is_some() {
                        fleet_step(
                            log.as_ref(),
                            daemon,
                            fleet_trace.as_deref(),
                            &conn,
                            &pid,
                            "rechallenged",
                            &format!(
                                "epoch-rotated retired_ours={cleared_ours} cleared_theirs={cleared_theirs}"
                            ),
                            "none",
                            "none",
                        );
                        let n = bind_resets.entry(pid.clone()).or_insert(0);
                        *n = n.saturating_add(1);
                        fleet_hello_note(
                            log.as_ref(),
                            fleet_trace.as_deref(),
                            &format!(
                                "fhello-bind pid={pid} event=epoch-rotated from={held_epoch:?} to={installed:?} event_source={event_source:?} retired_ours={cleared_ours} cleared_theirs={cleared_theirs} resets={n}"
                            ),
                        );
                    }
                }
                if let Some(e) = installed {
                    bind_epoch.insert(pid.clone(), e);
                    bind_source.insert(pid.clone(), e.source);
                }
                // No exporter on this transport: open the challenge. Our nonce
                // goes out now; anything we SEND waits until theirs arrives.
                if t.channel_binding().is_none() {
                    // Generate ONCE per link, not per ChannelReady. This fires
                    // again on every re-establish and re-announce, and a fresh
                    // nonce here would invalidate the one the peer is already
                    // signing against, which shows up as a permanent
                    // "signature or channel-binding mismatch". The nonce is
                    // dropped with the link, so a genuinely new link still gets a
                    // new one. Re-send the stored value every time, so a peer
                    // that missed the first copy still gets it.
                    let minted = !bind_ours.contains_key(&pid);
                    let nonce = bind_ours
                        .entry(pid.clone())
                        .or_insert_with(link_nonce)
                        .clone();
                    if let Some(e) = installed {
                        let now = Instant::now();
                        bind_challenge
                            .entry(pid.clone())
                            .and_modify(|c| c.note_sent(now))
                            .or_insert_with(|| fleet_bind::Challenge::new(e, nonce.clone(), now));
                    }
                    let sent = t
                        .send_control(&json!({
                            "type": "l3-nonce",
                            "nonce": base64::engine::general_purpose::STANDARD.encode(&nonce),
                        }))
                        .await
                        .is_ok();
                    if ports.identity.fleet_rv().is_some() {
                        let prefix = nonce_prefix(&nonce);
                        if minted {
                            fleet_step(
                                log.as_ref(),
                                daemon,
                                fleet_trace.as_deref(),
                                &conn,
                                &pid,
                                "minted",
                                &format!("channel-ready nonce={prefix}"),
                                "dtls",
                                "none",
                            );
                        }
                        fleet_step(
                            log.as_ref(),
                            daemon,
                            fleet_trace.as_deref(),
                            &conn,
                            &pid,
                            "sent-nonce",
                            &format!(
                                "{} nonce={prefix}",
                                if sent { "channel-ready" } else { "send-failed" }
                            ),
                            "dtls",
                            "none",
                        );
                    }
                }
                // Only for a node that is actually IN a fleet: this fires on every
                // ChannelReady, and a user with no fleet has nothing to diagnose
                // here. It is what made the dial-glare visible, so it stays.
                if ports.identity.fleet_rv().is_some() {
                    log.debug(&format!(
                        "fleet-hello decision pid={pid}: rv={} pending={} shaped={} verified={} cb={} secret={:?}",
                        ports.identity.fleet_rv().is_some(),
                        fleet_pending.contains(&pid),
                        crate::recv::fleet::shaped_link(&conn, &pid, ports.identity.fleet_rv().as_deref()),
                        fleet_verified.contains(&pid),
                        t.channel_binding().is_some(),
                        conn.link(&pid)
                            .and_then(|l| l.expected_secret.as_ref().map(|(n, _)| n.clone())),
                    ));
                }
                // H1: a DataChannel's binding folds in its DTLS fingerprints.
                let link_fps = link_fingerprints(&conn, &pid).await;
                // Also when the peer is verified but we have not greeted it on
                // THIS binding: its hello for the new binding can be verified
                // before our rotation is processed, and the peer needs ours.
                if cfg!(feature = "fleet")
                    && (!fleet_verified.contains(&pid) || fleet_standing.hello_owed(&pid, installed))
                    && ports.identity.fleet_rv().is_some()
                    && (fleet_pending.contains(&pid)
                        || crate::recv::fleet::shaped_link(
                            &conn,
                            &pid,
                            ports.identity.fleet_rv().as_deref(),
                        ))
                {
                    // Mark it, so the L3 gate and the drop-cleanup track this link
                    // even when it arrived via warm-hold rather than presence.
                    if cfg!(feature = "fleet") {
                        fleet_pending.insert(pid.clone());
                    }
                    if let Some(sign_cb) = signing_binding(&t, &pid, &bind_theirs, link_fps.as_ref()) {
                        match ports
                            .identity
                            .make_fleet_hello(&sign_cb, &ports.env.display_name)
                        {
                            Ok(hello) => {
                                let sent = t.send_control(&hello).await.is_ok();
                                // Stamped only once it went out, so a failed
                                // send stays owed and the next ChannelReady
                                // retries it.
                                if let (true, Some(e)) = (sent, installed) {
                                    fleet_standing.greeted(&pid, e);
                                }
                                fleet_step(
                                    log.as_ref(),
                                    daemon,
                                    fleet_trace.as_deref(),
                                    &conn,
                                    &pid,
                                    "sent-hello",
                                    if sent { "channel-ready" } else { "send-failed" },
                                    cb_kind(&t),
                                    "none",
                                );
                            }
                            Err(e) => log.debug(&format!("fleet-hello not sent to {pid}: {e}")),
                        }
                    }
                }
                #[cfg(feature = "mesh")]
                if let Some(l3) = l3.as_ref() {
                    if let Some(sign_cb) = signing_binding(&t, &pid, &bind_theirs, link_fps.as_ref()) {
                        if let Some(ann) = l3.make_announce(&sign_cb) {
                            let _ = t.send_control(&ann.to_json()).await;
                        }
                    }
                    if let Some(cb) = in_binding(&t, &pid, &bind_ours, link_fps.as_ref()) {
                        if let Some(pending) = l3_seen.get(&pid) {
                            if let Ok(ip) = pending.verify(&cb) {
                                // Seq check AFTER verify, never before, so an
                                // unauthenticated message cannot poison the
                                // last-seen map. verify() proves the key, the
                                // channel binding and possession; none of those
                                // stop a genuine announce being replayed onto
                                // the SAME channel later.
                                if fleet_bind::is_own_device(&pending.pubkey, host.overlay_pubkey().ok()) {
                                    // Our own overlay key, from a peer: never a
                                    // route to install.
                                    log.debug(&format!(
                                        "  l3-announce from {pid} ignored: {}",
                                        fleet_bind::OWN_DEVICE_KEY
                                    ));
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        "ignored",
                                        concat!("announce-", "own-device-key"),
                                        "none",
                                        "none",
                                    );
                                } else if !crate::recv::fleet::route_ok(
                                    &conn,
                                    &pid,
                                    pending.relay_datagrams,
                                ) {
                                    log.debug(&format!(
                                        "  l3-announce from {pid} ignored: relayed link and peer does not advertise relay datagrams"
                                    ));
                                } else if overlay_key_refused(
                                    &ports,
                                    host.as_ref(),
                                    &pending.pubkey,
                                ) {
                                    // The overlay key IS the device key: a
                                    // revoked or forgotten device gets no route.
                                    log.debug(&format!(
                                        "  l3-announce from {pid} ignored: its key is revoked here"
                                    ));
                                } else if l3.accept_seq(&pending.pubkey, pending.seq).await {
                                    let who =
                                        conn.link(&pid).map(|l| l.shown()).unwrap_or_default();
                                    let v4 = pending.addr_v4();
                                    l3.add_peer(&pid, &who, ip.into(), Some(v4.into()), t.clone())
                                        .await;
                                    // Store overlay addresses for `tunlion addr <device>`
                                    let store = ports.store.clone();
                                    let who_owned = who.to_string();
                                    tokio::spawn(async move {
                                        let _ = crate::sim_rt::run_blocking(move || {
                                            store.devices_touch(&who_owned, Some(ip), Some(v4));
                                        })
                                        .await;
                                    });
                                } else {
                                    log.debug(&format!(
                                        "  l3-announce from {pid} ignored: stale sequence {}",
                                        pending.seq
                                    ));
                                }
                            }
                        }
                    }
                }
                // Name the peer once, and only by a name. A second link to the
                // same sender (a candidate or a re-dial) announced itself again,
                // and a link not yet named by proof announced its raw signaling
                // id: the lab read "ok w1-a" then "ok DrUEPIADYWGghg6rAAVO".
                let announce = conn.link(&pid).and_then(|l| {
                    let label = l.label().to_string();
                    let raw = crate::conn::label_is_raw_id(&label, &pid, l.uid.as_deref())
                        || conn.links.keys().any(|k| k == &label);
                    let dup = conn.links.iter().any(|(k, o)| {
                        k != &pid && o.presence == Presence::Ready && o.label() == label
                    });
                    if (raw && !log.enabled(Level::Debug)) || dup {
                        log.debug(&format!("link ready: {label} (pid {pid}), not announced"));
                        None
                    } else {
                        Some(label)
                    }
                });
                if let Some(l) = conn.link_mut(&pid) {
                    if let Some(label) = &announce {
                        log.say(&format!(
                            "  {} {}",
                            log.paint(Tone::Ok, log.glyph_ok()),
                            log.paint(Tone::Bold, label)
                        ));
                    }
                    l.transport = Some(t.clone());
                    l.presence = Presence::Ready;
                    let is_direct = l.direct;
                    let direct_route = l.direct_route;
                    if let Some(p) = l.peer.clone() {
                        let log = log.clone();
                        let host = host.clone();
                        tokio::spawn(async move {
                            // ICE may renominate; retry briefly (mirrors the
                            // browser's _detectRoute attempts) so fast transfers
                            // still get a route line before the process exits.
                            for _ in 0..6 {
                                tokio::time::sleep(Duration::from_millis(400)).await;
                                if let Some(r) = p.route().await {
                                    // CRITICAL: the route label is the value-prop,
                                    // direct vs relayed. Always shown, even under -q.
                                    log.debug(&format!(
                                        "    {}",
                                        log.paint(Tone::Dim, &format!("route: {}", p.route_shown(&r).await))
                                    ));
                                    // Relay honesty (§3.3): the quiet `route:` line
                                    // is legible but not loud. When the route is
                                    // actually the TURN relay, print the honest
                                    // one-line banner so the user is never unaware
                                    // they're on a middleman path. CRITICAL.
                                    if r == filament_transport::net::ROUTE_RELAY {
                                        log.critical(&format!("    {}", host.relay_banner()));
                                    }
                                    break;
                                }
                            }
                        });
                    } else if is_direct {
                        log.debug(&format!(
                            "    {}",
                            log.paint(
                                Tone::Dim,
                                &format!(
                                    "route: {}",
                                    crate::conn::shown_direct_route(direct_route, &t)
                                )
                            )
                        ));
                    }
                }
                // Warm-reuse readiness: proactively prove our identity to a KNOWN
                // peer on a RELAY/WebRTC link (a DIRECT link is born-verified at
                // adoption, so it skips this). `send_cmd` already does this on its
                // active transfer link (the ChannelReady proof ~5205); the daemon
                // must too, otherwise a passively-held link reaches `✓` but neither
                // end ever sets `verified_name`, so `warm_link_for` rejects it and
                // the FIRST ssh/pty/netcat to an idle paired peer eats a full cold
                // establish. Symmetric by construction: both daemons send, both
                // verify (the `pair-proof` handler below), both can then warm-reuse.
                // No guard, mirroring send_cmd: re-proving on a reconnect is
                // harmless and just refreshes trust.
                let proof_creds = conn.link(&pid).and_then(|l| {
                    if l.direct {
                        return None;
                    }
                    let (_n, sec) = l.expected_secret.clone()?;
                    Some((sec, l.uid.clone().unwrap_or_default(), l.peer.clone()))
                });
                if let Some((sec, uid, peer)) = proof_creds {
                    if let Some((my_fp, their_fp)) = match peer {
                        Some(p) => p.fingerprints().await,
                        None => None,
                    } {
                        let mac =
                            proof_for(&sec, &conn.my_uid, &conn.my_uid, &uid, &my_fp, &their_fp);
                        let _ = t
                            .send_control(&json!({ "type": "pair-proof", "mac": mac }))
                            .await;
                    }
                }
                // L1-a: on the `recv <code>` path, this peer is a CANDIDATE sender.
                // Mint its own ephemeral ceremony (bounded) and arm its per-peer
                // budget plus the overall backstop. The progression block (top of
                // loop) drives every candidate independently; file-offers are not
                // accepted until ONE peer's ceremony confirms (`recv_pake_done`),
                // and then only from that authenticated peer. A stored pairing
                // secret authenticates that known device, but does not prove it
                // minted this one-time code, so every candidate still runs PAKE.
                if recv_code_path && !*recv_pake_done {
                    if st.recv_cers.contains_key(&pid) {
                        // Ceremony already minted (its PAKE traffic arrived first);
                        // just make sure its budgets are armed.
                        st.recv_deadlines
                            .entry(pid.clone())
                            .or_insert_with(|| Instant::now() + recv_pake_budget);
                        recv_pake_overall_deadline
                            .get_or_insert_with(|| Instant::now() + recv_pake_budget);
                    } else if st.recv_cers.len() < RECV_MAX_CANDIDATES {
                        if let Some((pw, np)) = &recv_pake_template {
                            st.recv_cers.insert(
                                pid.clone(),
                                Ceremony::new(
                                    pw,
                                    np,
                                    crate::recv::ceremony::pair_v2_caps(),
                                    filament_id::IntroScope::Device.to_byte(),
                                ),
                            );
                            st.recv_deadlines
                                .insert(pid.clone(), Instant::now() + recv_pake_budget);
                            // Once per receive, not once per candidate in the room.
                            if recv_pake_overall_deadline.is_none() {
                                log.say(&log.paint(Tone::Dim, "  authenticating..."));
                            }
                            recv_pake_overall_deadline
                                .get_or_insert_with(|| Instant::now() + recv_pake_budget);
                        }
                    }
                }
            }
            Ev::Control(pid, v) => match {
                // A sender reads these link-wide frames too: copy them to any
                // warm send riding this link (`l2::warm_send`).
                l2::warm_send::copy_link_frame(&pid, &v);
                log_ctl_rx(&pid, v["type"].as_str(), log.as_ref())
            } {
                // An answer to a warm send's offer belongs to that send, not to
                // this loop: hand it over and act on nothing.
                Some("file-accept" | "file-decline" | "file-pending" | "delivery-ack")
                    if l2::warm_send::route_answer(&pid, &v) => {}
                // Local discovery hello: remember the peer's addresses and key.
                // Only from a link whose identity is proven by its pair secret;
                // a fleet link before its certificate, or a code link, is not.
                // Checking the name against devices.json (a read) and storing
                // the addresses (a write, an fsync and a rename of the LAN
                // peer file) wait for the disk: off the loop, in arrival
                // order (StoreLane). Nothing is answered, so nothing waits.
                Some(tunlion_lan::record::HELLO_TYPE) => {
                    let who = conn.link(&pid).filter(|l| l.trusted).and_then(|l| l.verified_name.clone());
                    match (conn.lan.clone(), who) {
                        (Some(svc), Some(name)) => {
                            let (host, v, pid) = (host.clone(), v.clone(), pid.clone());
                            store_lane.write(move || {
                                let paired = host
                                    .devices_load()
                                    .iter()
                                    .any(|(n, _)| n.eq_ignore_ascii_case(&name));
                                let learned = paired && svc.learn(&name, &v);
                                StoreDone::LanLearned { pid, name, paired, learned }
                            });
                        }
                        _ => log.debug(&format!("lan: hello from {pid} ignored (identity not proven)")),
                    }
                }
                // The post-PAKE promotion's handoff: the sender asks us to move
                // to the direct link at its frame boundary (crate::handoff).
                Some("path-promote" | "path-promoted" | "path-declined" | "path-stay") => {
                    let _ = conn.on_promote_control(&pid, &v).await;
                }
                // L3 (serve_tun): the peer announced its overlay IP. Route that IP
                // to this link and start pumping its datagrams into our TUN. Only
                // when we run an overlay ourselves; ignored otherwise.
                // Check BEFORE the catch-all guard so announces that race ahead of
                // link creation are cached in l3_seen for replay on ChannelReady.
                // The peer's half of the link challenge (transports with no
                // RFC-5705 exporter). Store it, then send everything that was
                // waiting on a binding: our announce, and our fleet-hello.
                // Fleet policy relayed by a sibling. Only ops the OWNER signed
                // survive `merge_owner_cap_ops`, so a peer can relay policy but
                // never author it.
                // The merge is a locked read-modify-write of devices.json with
                // an fsync (when the batch is not empty), and every verified
                // hello re-pushes the policy: off the loop, in order
                // (StoreLane).
                Some("fleet-policy") => {
                    if let Some(ops) = v["ops"].as_array().filter(|ops| !ops.is_empty()) {
                        let (store, ops, pid) = (ports.store.clone(), ops.clone(), pid.clone());
                        store_lane.write(move || StoreDone::PolicyMerged {
                            new_ops: store.merge_owner_cap_ops(&ops),
                            pid,
                        });
                    }
                }
                #[cfg(feature = "mesh")]
                Some("l3-nonce") => {
                    match v["nonce"].as_str().map(unb64) {
                        // A challenge is answered only when the peer chose it:
                        // one equal to a nonce we issued is refused and nothing
                        // is bound or signed from it (recv/fleet_bind.rs).
                        Some(Ok(nonce))
                            if nonce.len() >= 16
                                && fleet_bind::accept_peer_nonce(
                                    &nonce,
                                    bind_ours.values().map(|n| n.as_slice()),
                                    bind_retired.values(),
                                )
                                .is_err() =>
                        {
                            fleet_step(
                                log.as_ref(),
                                daemon,
                                fleet_trace.as_deref(),
                                &conn,
                                &pid,
                                "ignored",
                                fleet_bind::REFLECTED_CHALLENGE,
                                "none",
                                "none",
                            );
                            fleet_hello_note(
                                log.as_ref(),
                                fleet_trace.as_deref(),
                                &format!(
                                    "fhello-bind pid={pid} event=challenge-refused why={}",
                                    fleet_bind::REFLECTED_CHALLENGE
                                ),
                            );
                        }
                        Some(Ok(nonce)) if nonce.len() >= 16 => {
                            if ports.identity.fleet_rv().is_some() {
                                fleet_step(
                                    log.as_ref(),
                                    daemon,
                                    fleet_trace.as_deref(),
                                    &conn,
                                    &pid,
                                    "recv-nonce",
                                    &format!("ok nonce={}", nonce_prefix(&nonce)),
                                    "dtls",
                                    "none",
                                );
                            }
                            bind_theirs.insert(pid.clone(), nonce);
                            if let Some(t) = conn.transport_of(&pid) {
                                let link_fps = link_fingerprints(&conn, &pid).await;
                                if let Some(sign_cb) =
                                    signing_binding(&t, &pid, &bind_theirs, link_fps.as_ref())
                                {
                                    #[cfg(feature = "mesh")]
                                    if let Some(l3) = l3.as_ref() {
                                        if let Some(ann) = l3.make_announce(&sign_cb) {
                                            let _ = t.send_control(&ann.to_json()).await;
                                        }
                                    }
                                    // Answer EVERY nonce with a fresh hello, even
                                    // one we have already greeted. A repeat nonce
                                    // means the peer could not verify what we sent
                                    // (its challenge had not reached us when we
                                    // signed) and is asking again. Honouring
                                    // the hello marker here would leave it waiting
                                    // forever for a proof we refuse to re-send.
                                    // Not gated on our own verdict of the peer: the
                                    // peer re-sends its nonce (bounded) exactly when
                                    // it has not verified US, and only a hello
                                    // answers that.
                                    if cfg!(feature = "fleet") {
                                        if let Ok(hello) = ports
                                            .identity
                                            .make_fleet_hello(&sign_cb, &ports.env.display_name)
                                        {
                                            let sent = t.send_control(&hello).await.is_ok();
                                            if let (true, Some(e)) = (sent, link_epoch(&conn, &pid)) {
                                                fleet_standing.greeted(&pid, e);
                                            }
                                            fleet_step(
                                                log.as_ref(),
                                                daemon,
                                                fleet_trace.as_deref(),
                                                &conn,
                                                &pid,
                                                "sent-hello",
                                                if sent { "nonce-answer" } else { "send-failed" },
                                                cb_kind(&t),
                                                "none",
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        // A short or malformed nonce is refused rather than used:
                        // a peer that picks a weak challenge would weaken OUR
                        // replay protection, not theirs.
                        _ => {
                            log.debug(&format!(
                                "l3-nonce from {pid} ignored: missing or too short"
                            ));
                            if ports.identity.fleet_rv().is_some() {
                                fleet_step(
                                    log.as_ref(),
                                    daemon,
                                    fleet_trace.as_deref(),
                                    &conn,
                                    &pid,
                                    "recv-nonce",
                                    "missing-or-short",
                                    "none",
                                    "none",
                                );
                            }
                        }
                    }
                }
                // Fleet auto-mesh: a same-owner device is presenting its
                // certificate. Three things must hold together (fleet.rs): live
                // possession bound to THIS link, a certificate chaining to OUR
                // owner key, and both naming the same device key. Anything less
                // and the link stays unverified, so it never gains a route.
                #[cfg(feature = "fleet")]
                Some(fleet::HELLO) => {
                    let link_fps = link_fingerprints(&conn, &pid).await;
                    let hello_t = conn.transport_of(&pid);
                    // Every binding this hello may verify against: the exporter,
                    // or our current nonce then any retired nonce still inside
                    // its TTL, each over THIS link's DTLS fingerprint pair.
                    let hello_cbs: Vec<Vec<u8>> = match hello_t.as_ref() {
                        None => Vec::new(),
                        Some(t) => match t.channel_binding() {
                            Some(x) => vec![x],
                            None => fleet_bind::verify_candidates(
                                bind_ours.get(&pid).map(|n| n.as_slice()),
                                bind_retired.get(&pid),
                                Instant::now(),
                                |n| nonce_binding(t, link_fps.as_ref(), n),
                            ),
                        },
                    };
                    let cb = hello_cbs.first().cloned();
                    let owner = ports.identity.fleet_owner_pub();
                    // What this hello's binding decision rested on, for the
                    // `fhello-verdict` line every arm below emits exactly once.
                    let fhello_ctx = fleet_hello_context(
                        &pid,
                        hello_t.as_ref(),
                        cb.is_some(),
                        bind_ours.contains_key(&pid),
                        bind_theirs.contains_key(&pid),
                        link_fps.as_ref(),
                        bind_source.get(&pid).copied(),
                        bind_resets.get(&pid).copied().unwrap_or(0),
                        &v,
                    );
                    // Release this extra handle now: the arms below may drop the
                    // link, and its close must not wait on a clone held here.
                    let hello_had_transport = hello_t.is_some();
                    let hello_cb = match &hello_t {
                        Some(t) if cb.is_some() => cb_kind(t),
                        _ => "none",
                    };
                    let claimed_dev: String = identity::DeviceCert::from_json(&v["cert"])
                        .map(|c| hex::encode(c.device_pub).chars().take(16).collect())
                        .unwrap_or_else(|| "none".into());
                    drop(hello_t);
                    // A sibling link (met on the fleet channel, no pair secret):
                    // the only kind the owner's roster governs. A paired link
                    // carries its own, pairwise, authorization and is unchanged.
                    let sibling_link = crate::recv::fleet::shaped_link(
                        &conn,
                        &pid,
                        ports.identity.fleet_rv().as_deref(),
                    );
                    match (cb, owner) {
                        (Some(cb), Some(owner)) => {
                            let now_s = identity::now_secs();
                            let mut verdict = fleet::verify_hello(&v, &cb, &owner, now_s);
                            for (i, alt) in hello_cbs.iter().enumerate().skip(1) {
                                if verdict.is_ok() {
                                    break;
                                }
                                verdict = fleet::verify_hello(&v, alt, &owner, now_s);
                                if verdict.is_ok() {
                                    log.debug(&format!(
                                        "fleet-hello from {pid} verified with retired nonce #{i}"
                                    ));
                                }
                            }
                            #[cfg(feature = "mesh")]
                            let own_device_pub: Option<[u8; 32]> = host.overlay_pubkey().ok();
                            #[cfg(not(feature = "mesh"))]
                            let own_device_pub: Option<[u8; 32]> = None;
                            match verdict {
                                // A verified hello carrying this device's own key
                                // is never admitted as a peer.
                                Ok(ok) if fleet_bind::is_own_device(&ok.device_pub, own_device_pub) => {
                                    fleet_unlisted_hellos.remove(&pid);
                                    log.debug(&format!(
                                        "fleet-hello from {pid} refused: {}",
                                        fleet_bind::OWN_DEVICE_KEY
                                    ));
                                    fleet_hello_note(
                                        log.as_ref(),
                                        fleet_trace.as_deref(),
                                        &format!(
                                            "fhello-verdict {fhello_ctx} outcome=refused why={} dev={}",
                                            fleet_bind::OWN_DEVICE_KEY,
                                            hex::encode(ok.device_pub)
                                        ),
                                    );
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        "refused",
                                        fleet_bind::OWN_DEVICE_KEY,
                                        hello_cb,
                                        &hex::encode(ok.device_pub)[..16],
                                    );
                                    fleet_pending.remove(&pid);
                                    fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                                    // Drop first: its close releases a sync task parked in a write.
                                    conn.drop_link(&pid);
                                    sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                                }
                                Ok(ok)
                                    if sibling_link
                                        && !ports.identity.device_cert_revoked(&ok.device_pub)
                                        && !ports.identity.sibling_admissible(&ok.device_pub) =>
                                {
                                    // Certificate fine, owner roster silent on
                                    // it: not admitted. Re-tried on the next
                                    // accepted roster (see fleet_unlisted_hellos).
                                    log.debug(&format!(
                                        "fleet-hello from {pid} held: not listed in the owner's roster"
                                    ));
                                    fleet_hello_note(
                                        log.as_ref(),
                                        fleet_trace.as_deref(),
                                        &format!(
                                            "fhello-verdict {fhello_ctx} outcome=held why=not-in-owner-roster dev={}",
                                            hex::encode(ok.device_pub)
                                        ),
                                    );
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        "held",
                                        "not-in-owner-roster",
                                        hello_cb,
                                        &hex::encode(ok.device_pub)[..16],
                                    );
                                    fleet_unlisted_hellos.insert(
                                        pid.clone(),
                                        DeferredControl {
                                            value: v.clone(),
                                            source: event_source,
                                        },
                                    );
                                }
                                Ok(ok) if ports.identity.device_cert_revoked(&ok.device_pub) => {
                                    fleet_unlisted_hellos.remove(&pid);
                                    log.debug(&format!(
                                        "fleet-hello from {pid} refused: device revoked (device {})",
                                        hex::encode(ok.device_pub)
                                    ));
                                    fleet_hello_note(
                                        log.as_ref(),
                                        fleet_trace.as_deref(),
                                        &format!(
                                            "fhello-verdict {fhello_ctx} outcome=refused why=device-revoked dev={}",
                                            hex::encode(ok.device_pub)
                                        ),
                                    );
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        "refused",
                                        "device-revoked",
                                        hello_cb,
                                        &hex::encode(ok.device_pub)[..16],
                                    );
                                    fleet_pending.remove(&pid);
                                    fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                                    // Drop first: its close releases a sync task parked in a write.
                                    conn.drop_link(&pid);
                                    sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                                }
                                Ok(ok) => {
                                    fleet_unlisted_hellos.remove(&pid);
                                    // verified_name is the CAP-STORE KEY, so it is
                                    // resolved from the PROVEN certificate key, never
                                    // from the name the peer sent. A peer that could
                                    // name itself could name itself after a device
                                    // that holds grants.
                                    let proven_name =
                                        ports.identity.device_name_for_pub(&ok.device_pub);
                                    // The verdict, stamped with the binding epoch it
                                    // was earned on, and the link's sibling standing.
                                    // The ceiling comes from the RECORD, which is
                                    // what `tunlion grant` edits. Hardcoding it
                                    // empty made auto-mesh peers ungrantable: the
                                    // grant landed in devices.json and the live
                                    // link kept refusing, so `grant` silently did
                                    // nothing for exactly the devices this feature
                                    // adds. A sibling we hold no record for still
                                    // gets nothing, which is the intended
                                    // reachability-without-capability default.
                                    let fresh = admit_verified_fleet_hello(
                                        &mut *conn,
                                        &mut *fleet_standing,
                                        &mut *fleet_verified,
                                        &pid,
                                        proven_name.clone(),
                                        ok.owner_pub,
                                        ok.device_pub,
                                        ok.cert_expires,
                                    );
                                    // Overwritten below by the fresh-hello decision.
                                    let mut fhello_outcome =
                                        String::from("outcome=admitted why=repeat-hello-on-verified-link");
                                    // Identity has settled: replay whatever arrived
                                    // while it had not. This belongs HERE, beside
                                    // the insert, not in the `fresh` branch below:
                                    // the deferral waits on "verified", and a link
                                    // that re-verifies is verified just the same.
                                    {
                                        let replay: Vec<_> = fleet_deferred_offers
                                            .iter()
                                            .filter(|(p, _, _)| p == &pid)
                                            .cloned()
                                            .collect();
                                        fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                                        for (p, ov, _) in replay {
                                            log.debug(&format!(
                                                "fleet: replaying offer deferred while {p} was unverified"
                                            ));
                                            let _ = tx.send(ov.into_event(&p));
                                        }
                                    }
                                    // Reachability, NOT capability: an empty
                                    // ceiling. The link forms, warm-hold keeps it
                                    // and L3 routes to it, while transfer, shell
                                    // and mount still need their own grant. The
                                    // link was admitted above, with the verdict.
                                    // Answer once, so a mutual hello terminates.
                                    // Signed like every outgoing hello: over the
                                    // binding the PEER verifies with (its nonce,
                                    // `signing_binding`), never over ours. With no
                                    // peer nonce yet there is nothing to sign; the
                                    // peer's own challenge retry delivers one and
                                    // the `l3-nonce` arm answers it. "Once" is per
                                    // binding epoch: a hello we sent on an older
                                    // binding was signed over one the peer no
                                    // longer verifies with, so it is owed again.
                                    if fleet_standing.hello_owed(&pid, link_epoch(&conn, &pid)) {
                                        if let Some(t) = conn.transport_of(&pid) {
                                            if let Some(sign_cb) =
                                                signing_binding(&t, &pid, &bind_theirs, link_fps.as_ref())
                                            {
                                                if let Ok(hello) = ports
                                                    .identity
                                                    .make_fleet_hello(&sign_cb, &ports.env.display_name)
                                                {
                                                    let sent = t.send_control(&hello).await.is_ok();
                                                    if let (true, Some(e)) = (sent, link_epoch(&conn, &pid)) {
                                                        fleet_standing.greeted(&pid, e);
                                                    }
                                                    fleet_step(
                                                        log.as_ref(),
                                                        daemon,
                                                        fleet_trace.as_deref(),
                                                        &conn,
                                                        &pid,
                                                        "sent-hello",
                                                        if sent { "answer-once" } else { "send-failed" },
                                                        cb_kind(&t),
                                                        "none",
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    // Re-announce our overlay address: an announce
                                    // that arrived while this link was unverified
                                    // was DROPPED (below), so without this the
                                    // route would never form.
                                    #[cfg(feature = "mesh")]
                                    if let Some(l3) = l3.as_ref() {
                                        if let Some(t) = conn.transport_of(&pid) {
                                            if let Some(sign_cb) = signing_binding(
                                                &t,
                                                &pid,
                                                &bind_theirs,
                                                link_fps.as_ref(),
                                            ) {
                                                if let Some(ann) = l3.make_announce(&sign_cb) {
                                                    let _ = t.send_control(&ann.to_json()).await;
                                                }
                                            }
                                        }
                                    }
                                    // Fleet policy push. Enrollment seeds a device
                                    // once; grants made LATER would never reach it,
                                    // so re-push on every verified hello. The peer
                                    // verifies each op against the owner key it
                                    // already holds, and merging is idempotent, so
                                    // repeating this is cheap and self-healing.
                                    {
                                        let ops = ports.store.owner_signed_cap_ops();
                                        if !ops.is_empty() {
                                            if let Some(t) = conn.transport_of(&pid) {
                                                let _ = t
                                                    .send_control(&json!({
                                                        "type": "fleet-policy",
                                                        "ops": ops,
                                                    }))
                                                    .await;
                                            }
                                        }
                                    }
                                    if fresh {
                                        // Proven petname when we have one; otherwise
                                        // the claimed display name, presentation only.
                                        let shown =
                                            proven_name.clone().unwrap_or(ok.claimed_name.clone());
                                        // Record the sibling so `tunlion devices`
                                        // can show the fleet. Deliberately with NO
                                        // pair secret: host.devices_load() filter-maps on
                                        // `secret`, so this record can never become a
                                        // channel subscription or a dial target. It is
                                        // an INDEX ENTRY, not an authorization, and the
                                        // empty ceiling it carries matches the link's.
                                        fhello_outcome = format!(
                                            "outcome=admitted why=proven-name name={:?}",
                                            shown
                                        );
                                        if proven_name.is_none() {
                                            // Transplant refusal: compare the SANITIZED
                                            // name -- the store keys on the sanitized
                                            // form, so "laptop " or control-char variants
                                            // must match "laptop" here, not slip past to
                                            // land on it in the write below. Bounded to
                                            // the same length the other network-supplied
                                            // strings get: the name is peer-controlled, and
                                            // an unbounded one would be a log/record flood.
                                            let shown: String = ports
                                                .store
                                                .sanitize_device_name(&shown)
                                                .chars()
                                                .take(64)
                                                .collect();
                                            // A claimed name matching an EXISTING record
                                            // is never indexed under. The store pin
                                            // below would refuse the write anyway; this
                                            // refuses before attempting it and never
                                            // binds the link to the name.
                                            let name_taken =
                                                std::fs::read_to_string(ports.store.devices_path())
                                                    .ok()
                                                    .and_then(|raw| {
                                                        serde_json::from_str::<Value>(&raw).ok()
                                                    })
                                                    .and_then(|v| v.as_array().cloned())
                                                    .map(|arr| {
                                                        arr.iter().any(|d| {
                                                            d["name"].as_str()
                                                                == Some(shown.as_str())
                                                        })
                                                    })
                                                    .unwrap_or(false);
                                            fhello_outcome = format!(
                                                "outcome=admitted why=unindexed-no-cert name={:?}",
                                                shown
                                            );
                                            if name_taken {
                                                // The link stays verified; only the
                                                // name is not adopted. Never logged as
                                                // `refused`, which means not admitted.
                                                fhello_outcome = format!(
                                                    "outcome=admitted why=name-refused-existing-record name={:?}",
                                                    shown
                                                );
                                                // A REFUSAL, not chatter: a peer tried to
                                                // take over another device's identity. Emitted
                                                // at Critical so `-q` cannot hide it, with a
                                                // STABLE TOKEN first so gates and log
                                                // pipelines match on structure rather than on
                                                // prose that a later edit may reword.
                                                log.critical(&format!(
                                                    "l2: refuse reason=name-taken claimed='{shown}' existing='{shown}' (this is not the device paired under that name)"
                                                ));
                                            } else if let Some(cert) =
                                                identity::DeviceCert::from_json(&v["cert"])
                                            {
                                                // Strict: a peer-asserted name may never
                                                // take over a pinned identity (F1).
                                                //
                                                // Off the loop (StoreLane): this is a
                                                // locked read-modify-write of
                                                // devices.json with an fsync, and run
                                                // here it held the loop for as long as
                                                // the disk took, on every first hello
                                                // from a sibling with no record. The
                                                // link is bound to the stored name
                                                // when the write reports back (the
                                                // store-lane stretch at the top of the
                                                // loop), and only if it is still this
                                                // link, proven by this device key.
                                                // The name is still the PROVEN one: it
                                                // comes from the certificate verified
                                                // here.
                                                fhello_outcome = format!(
                                                    "outcome=admitted why=indexing name={:?}",
                                                    shown
                                                );
                                                if fleet_indexing.insert(ok.device_pub) {
                                                    let store = ports.store.clone();
                                                    let generation = conn
                                                        .link(&pid)
                                                        .map(|l| l.generation)
                                                        .unwrap_or_default();
                                                    let (pid, device_pub, shown) =
                                                        (pid.clone(), ok.device_pub, shown.clone());
                                                    store_lane.write(move || {
                                                        let result = store
                                                            .devices_upsert_atomic(
                                                                &shown,
                                                                None,
                                                                Some(&cert),
                                                                Some(&[]),
                                                                Some(identity::IntroScope::Device.to_byte()),
                                                                None,
                                                                None,
                                                                false,
                                                            )
                                                            .map_err(|e| e.to_string());
                                                        StoreDone::FleetIndexed {
                                                            pid,
                                                            generation,
                                                            device_pub,
                                                            shown,
                                                            result,
                                                        }
                                                    });
                                                }
                                            }
                                        }
                                        // The overlay route was installed at announce
                                        // time, when this link had no name yet, so its
                                        // MagicDNS entry still reads as the placeholder.
                                        // Correct it now that the certificate has named
                                        // the device.
                                        #[cfg(feature = "mesh")]
                                        if let Some(l3) = l3.as_ref() {
                                            if l3.rename_peer(&pid, &sanitize_host(&shown)).await {
                                                l3.refresh_hosts().await;
                                            }
                                        }
                                        log.say(&format!("fleet device '{shown}' joined the mesh"));
                                        // A link to a fleet peer is the only
                                        // chance a joined device gets to reach a
                                        // primary. Ask here rather than on a
                                        // timer: a device that is only
                                        // occasionally connected would otherwise
                                        // tick past its own expiry while offline.
                                        ports
                                            .identity
                                            .maybe_request_cert_renewal(&conn, &pid)
                                            .await;
                                    }
                                    fleet_hello_note(
                                        log.as_ref(),
                                        fleet_trace.as_deref(),
                                        &format!(
                                            "fhello-verdict {fhello_ctx} {fhello_outcome} fresh={fresh} dev={}",
                                            hex::encode(ok.device_pub)
                                        ),
                                    );
                                    let fhello_why = fhello_outcome
                                        .split_whitespace()
                                        .find_map(|w| w.strip_prefix("why="))
                                        .unwrap_or("unknown");
                                    // `refused` is reserved for a hello that was
                                    // NOT admitted. A name collision admits the
                                    // link under its proven key and only refuses
                                    // the name, so it is `admitted`.
                                    let (fhello_step, fhello_reason) =
                                        if fhello_why == "name-refused-existing-record" {
                                            ("admitted", "name-refused")
                                        } else {
                                            ("verified", fhello_why)
                                        };
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        fhello_step,
                                        fhello_reason,
                                        hello_cb,
                                        &hex::encode(ok.device_pub)[..16],
                                    );
                                }
                                Err(e) => {
                                    log.debug(&format!("fleet-hello from {pid} rejected: {e}"));
                                    fleet_hello_note(
                                        log.as_ref(),
                                        fleet_trace.as_deref(),
                                        &format!(
                                            "fhello-verdict {fhello_ctx} outcome=rejected why={:?}",
                                            e.to_string()
                                        ),
                                    );
                                    fleet_step(
                                        log.as_ref(),
                                        daemon,
                                        fleet_trace.as_deref(),
                                        &conn,
                                        &pid,
                                        "dropped",
                                        "verify-failed",
                                        hello_cb,
                                        &claimed_dev,
                                    );
                                    fleet_pending.remove(&pid);
                                    fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                                    // Drop first: its close releases a sync task parked in a write.
                                    conn.drop_link(&pid);
                                    sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                                }
                            }
                        }
                        (cb, owner) => {
                            log.debug(&format!(
                                "fleet-hello from {pid} ignored: no channel binding or no owner key"
                            ));
                            let why = if owner.is_none() {
                                "no-owner-key"
                            } else if !hello_had_transport {
                                "no-transport"
                            } else if cb.is_none() && !bind_ours.contains_key(&pid) {
                                "no-exporter-and-no-own-l3-nonce"
                            } else if cb.is_none() && link_fps.is_none() {
                                "no-exporter-and-no-dtls-fingerprints"
                            } else {
                                "no-binding"
                            };
                            fleet_hello_note(
                                log.as_ref(),
                                fleet_trace.as_deref(),
                                &format!("fhello-verdict {fhello_ctx} outcome=ignored why={why}"),
                            );
                            fleet_step(
                                log.as_ref(),
                                daemon,
                                fleet_trace.as_deref(),
                                &conn,
                                &pid,
                                "ignored",
                                why,
                                hello_cb,
                                &claimed_dev,
                            );
                        }
                    }
                }
                // A sibling's daemon brokered a private meeting place for one of
                // its one-shots. Join it, so the one-shot meets exactly us.
                //
                // ONLY from a link whose certificate we already verified. The
                // secret grants a meeting place and, on that place, the ordinary
                // known-device proof, so accepting one from an unverified link
                // would let mere presence on the fleet channel manufacture a
                // trusted-looking peering, which is the one thing this design says
                // presence must never buy.
                #[cfg(feature = "fleet")]
                Some("fleet-rendezvous") if fleet_verified.contains(&pid) => {
                    match v["secret"].as_str() {
                        Some(sec) if hex::decode(sec).map(|b| b.len()).ok() == Some(32) => {
                            let ch = host.channel_of(sec);
                            // Who brokered it, as PROVEN on this link by its
                            // fleet-hello. A link verified but missing any of
                            // these is not one to accept a meeting place from.
                            let broker = conn.link(&pid).and_then(|l| {
                                Some(crate::recv::revocation::BrokeredBy {
                                    device_pub: l.identity_device_pub?,
                                    owner_pub: l.identity_user_pub?,
                                    expires: l.identity_cert_expires?,
                                    name: l.verified_name.clone(),
                                })
                            });
                            match broker {
                                None => log.debug(&format!(
                                    "fleet-rendezvous from {pid} ignored: no proven identity on the link"
                                )),
                                // A meeting place is only as good as the sibling
                                // that brokered it: none from a revoked one. The
                                // link stops counting as verified, so this check
                                // (and its store read) runs once per link, and
                                // the sweep it requests closes it.
                                Some(broker)
                                    if ports.identity.device_cert_revoked(&broker.device_pub) =>
                                {
                                    fleet_verified.remove(&pid);
                                    fleet_standing.forget(&pid);
                                    *revocation_sweep_now = true;
                                    log.debug(&format!(
                                        "fleet-rendezvous from {pid} refused: device revoked"
                                    ));
                                }
                                Some(broker) if !sess.channels.contains(&ch) => {
                                    sess.channels.push(ch.clone());
                                    let _ = sio
                                        .emit("subscribe", json!({ "channels": [ch.clone()] }))
                                        .await;
                                    brokered.insert(ch, (sec.to_string(), broker));
                                    log.debug(&format!(
                                        "fleet-rendezvous: joined a brokered channel for {pid}"
                                    ));
                                }
                                Some(_) => {}
                            }
                        }
                        _ => log.debug("fleet-rendezvous: ignored a malformed secret"),
                    }
                }
                #[cfg(feature = "mesh")]
                Some("l3-announce") if l3.is_some() => {
                    // A fleet link that has not proven its certificate gets NO
                    // overlay route, and its announce is not even cached for
                    // replay. Otherwise mere presence on the meeting point would
                    // buy an IP route, which is the one thing the design says
                    // presence must never buy.
                    if crate::recv::fleet::identity_pending(
                        &conn,
                        &pid,
                        fleet_pending.contains(&pid),
                        fleet_verified.contains(&pid),
                    ) {
                        log.debug(&format!(
                            "l3-announce from unverified fleet link {pid} ignored"
                        ));
                        return Ok(Step::NextPass);
                    }
                    match Announce::from_json(&v) {
                        Ok(ann) => {
                            l3_seen.insert(pid.clone(), ann.clone());
                            // Try to process immediately if transport is available.
                            if let Some(l3) = l3.as_ref() {
                                let link_fps = link_fingerprints(&conn, &pid).await;
                                match conn.transport_of(&pid).and_then(|t| {
                                    in_binding(&t, &pid, &bind_ours, link_fps.as_ref())
                                        .map(|cb| (t, cb))
                                }) {
                                    Some((t, cb)) => match ann.verify(&cb) {
                                        Ok(ip) => {
                                            // Our own overlay key, from a peer: never
                                            // a route to install.
                                            if fleet_bind::is_own_device(
                                                &ann.pubkey,
                                                host.overlay_pubkey().ok(),
                                            ) {
                                                log.debug(&format!(
                                                    "  l3-announce from {pid} ignored: {}",
                                                    fleet_bind::OWN_DEVICE_KEY
                                                ));
                                                fleet_step(
                                                    log.as_ref(),
                                                    daemon,
                                                    fleet_trace.as_deref(),
                                                    &conn,
                                                    &pid,
                                                    "ignored",
                                                    concat!("announce-", "own-device-key"),
                                                    "none",
                                                    "none",
                                                );
                                                return Ok(Step::NextPass);
                                            }
                                            // The overlay key IS the device key: a
                                            // revoked or forgotten device gets no route.
                                            if overlay_key_refused(
                                                &ports,
                                                host.as_ref(),
                                                &ann.pubkey,
                                            ) {
                                                log.debug(&format!(
                                                    "  l3-announce from {pid} ignored: its key is revoked here"
                                                ));
                                                return Ok(Step::NextPass);
                                            }
                                            // Seq check AFTER verify, never before, so an
                                            // unauthenticated message cannot poison the
                                            // last-seen map. verify() proves address-is-key,
                                            // channel binding and possession; none of those
                                            // stop a GENUINE announce captured on this
                                            // channel from being replayed onto it later,
                                            // which is an address rollback (see accept_seq).
                                            if !l3.accept_seq(&ann.pubkey, ann.seq).await {
                                                log.debug(&format!(
                                                    "  l3-announce from {pid} ignored: stale sequence {}",
                                                    ann.seq
                                                ));
                                                return Ok(Step::NextPass);
                                            }
                                            let who = conn
                                                .link(&pid)
                                                .map(|l| l.shown())
                                                .unwrap_or_default();
                                            // Verify-order fix: overlay key vs pinned cert check happens HERE at overlay establishment,
                                            // not at expose time. Possession-proven key already committed at expose time (provisional).
                                            // On mismatch, tear down with named error, never overwrite anchor.
                                            // Durable trust is written ONLY after this check passes.
                                            {
                                                let p = ports.store.devices_path();
                                                if let Ok(raw) = std::fs::read_to_string(&p) {
                                                    if let Ok(arr) =
                                                        serde_json::from_str::<Vec<Value>>(&raw)
                                                    {
                                                        if let Err(e) = identity::check_overlay_against_pinned_cert(&arr, &who, &ann.pubkey) {
                                                            log.say(&log.paint(Tone::Warn, &format!("  {}", e)));
                                                            // Tear down: do not add peer, do not overwrite anchor, clear provisional
                                                            ports.identity.clear_provisional_identity(&who);
                                                            return Ok(Step::NextPass);
                                                        }
                                                    }
                                                }
                                            }
                                            // Promote provisional identity to durable if present and matches overlay key
                                            if let Some(prov_cert) =
                                                ports.identity.load_provisional_identity(&who)
                                            {
                                                if let Err(e) = identity::provisional_promote_ok(
                                                    &prov_cert,
                                                    &ann.pubkey,
                                                ) {
                                                    log.say(&log.paint(
                                                        Tone::Warn,
                                                        &format!(
                                                            "  {} for device {} - clearing provisional, no anchor written",
                                                            e, who
                                                        ),
                                                    ));
                                                    ports.identity.clear_provisional_identity(&who);
                                                    // Do not add peer, no durable write
                                                    return Ok(Step::NextPass);
                                                }
                                                // Check takeover guard and scope-aware anchor before promoting
                                                {
                                                    // For promote, use Device-scope as fixed convention for pair
                                                    let scope =
                                                        filament_id::IntroScope::Device.to_byte();
                                                    match ports.store.promote_provisional_identity(
                                                        &who, &prov_cert, scope,
                                                    ) {
                                                        Ok(_) => {
                                                            // Write durable anchor only after overlay assertion passes
                                                            ports
                                                                .identity
                                                                .clear_provisional_identity(&who);
                                                        }
                                                        Err(e) => {
                                                            log.say(&log.paint(
                                                                Tone::Warn,
                                                                &format!(
                                                                    "  takeover guard at overlay establishment: {}",
                                                                    e
                                                                ),
                                                            ));
                                                            ports
                                                                .identity
                                                                .clear_provisional_identity(&who);
                                                            return Ok(Step::NextPass);
                                                        }
                                                    }
                                                }
                                            }
                                            let v4 = ann.addr_v4();
                                            if !crate::recv::fleet::route_ok(
                                                &conn,
                                                &pid,
                                                ann.relay_datagrams,
                                            ) {
                                                log.debug(&format!(
                                                    "  L3 route for {who} withheld: relayed link and peer does not advertise relay datagrams"
                                                ));
                                                l3.set_peer_subnets(&pid, &t, &[]).await;
                                                return Ok(Step::NextPass);
                                            }
                                            l3.add_peer(
                                                &pid,
                                                &who,
                                                ip.into(),
                                                Some(v4.into()),
                                                t.clone(),
                                            )
                                            .await;
                                            log.say_folded(&format!(
                                                "  {} L3 peer {who}.mesh ({ip} / {v4})",
                                                log.paint(Tone::Ok, log.glyph_ok())
                                            ));
                                            let store = ports.store.clone();
                                            let who_owned = who.to_string();
                                            tokio::spawn(async move {
                                                let _ = crate::sim_rt::run_blocking(move || {
                                                    store.devices_touch(&who_owned, Some(ip), Some(v4));
                                                })
                                                .await;
                                            });

                                            // Subnet routes, after the peer is on
                                            // the overlay. Three conditions, in
                                            // increasing cost: the advertisement
                                            // must be SIGNED (verify_routes, which
                                            // also covers seq so a withdrawn prefix
                                            // cannot be resurrected), this machine
                                            // must ACCEPT routes from this device,
                                            // and the owner must have GRANTED each
                                            // prefix by name.
                                            let advertised = ann.verify_routes(&cb);
                                            // NO EMPTY-SET SHORTCUT. An announce
                                            // carrying no routes is not "nothing
                                            // to do", it is a WITHDRAWAL, and
                                            // set_peer_subnets is a full
                                            // restatement of what this peer
                                            // carries. Skipping the block left a
                                            // withdrawn route installed forever:
                                            // the operator cleared
                                            // advertise-routes, the peer stopped
                                            // advertising, and the receiver kept
                                            // routing through it. For an exit
                                            // node that is not a stale entry, it
                                            // is a default route pointing into a
                                            // tunnel nobody is carrying, which
                                            // is indistinguishable from the
                                            // machine losing the internet.
                                            {
                                                let accept = host
                                                    .settings_get_str_for(
                                                        "accept-routes",
                                                        Some(&who),
                                                    )
                                                    .map(|v| v == "on" || v == "true")
                                                    .unwrap_or(false);
                                                // The OWNER's public key, which is
                                                // not the same as holding the
                                                // owner's signing key.
                                                //
                                                // FOUND BY RUNNING IT, not by a
                                                // test: `UserKey::load` returns
                                                // None on a JOINED device, because
                                                // a fleet member has no user
                                                // signing key. Deriving the
                                                // resource from it therefore made
                                                // every fleet member refuse every
                                                // route, which is precisely the
                                                // population subnet routes exist
                                                // for. The owner's PUBLIC key is
                                                // carried in the device's own
                                                // certificate, which the owner
                                                // signed, so a joined device knows
                                                // it without holding anything
                                                // secret.
                                                let owner_pk =
                                                    ports.identity.owner_pub_for_resources();
                                                let idev = conn
                                                    .link(&pid)
                                                    .and_then(|l| l.identity_device_pub);
                                                let iusr = conn
                                                    .link(&pid)
                                                    .and_then(|l| l.identity_user_pub);
                                                // A DELEGATED principal's authority
                                                // is its enrollment ceiling, which
                                                // the owner signed inside the
                                                // invitation and enrollment
                                                // verified. That is the same source
                                                // transfer and mount are authorized
                                                // from, so route reads it too.
                                                //
                                                // Why it is needed at all: no grant
                                                // can bind to a fleet member (a
                                                // CapOp targets the owner user key
                                                // that every member presents, so it
                                                // cannot name one device), which is
                                                // why `grant` refuses outright. With
                                                // only the cap-store path, a router
                                                // that is a fleet member could never
                                                // be authorized by any route at all.
                                                //
                                                // Read the ceiling from the PERSISTED
                                                // record, not from the link's
                                                // principal. Which admission path ran
                                                // decides what the link says: a peer
                                                // that reconnects through fleet-hello
                                                // is admitted by admit_fleet as
                                                // FleetSibling, which carries no caps
                                                // at all, while only a fresh
                                                // enrollment produces Delegated{caps}.
                                                // Matching on Delegated therefore
                                                // worked exactly once per join and
                                                // silently stopped after the first
                                                // reconnect. The stored ceiling is the
                                                // same source `devices` renders and
                                                // `grant` consults, so all three agree
                                                // by construction.
                                                //
                                                // SCOPED, not a bare yes. The ceiling
                                                // entries are `route:<cidr>`, taken
                                                // from the signed invitation, so this
                                                // asks whether the advertised prefix
                                                // is INSIDE one the owner allowed. A
                                                // bare `route` used to authorise every
                                                // prefix a member cared to advertise,
                                                // 0.0.0.0/0 included, which is an exit
                                                // node the owner never agreed to.
                                                let ceiling = host
                                                    .principal_ceiling_for(&who)
                                                    .unwrap_or_default();
                                                let cap_entries = host.cap_store();
                                                let cap_now = host.now_secs();
                                                let RouteAcceptance {
                                                    accepted: ok,
                                                    declined,
                                                } = accept_advertised(
                                                    &advertised,
                                                    RoutePolicy {
                                                        accept_routes: accept,
                                                        ceiling: &ceiling,
                                                        owner_pub: owner_pk,
                                                        cap_store: &cap_entries,
                                                        device_pub: idev,
                                                        user_pub: iusr,
                                                        now: cap_now,
                                                    },
                                                );
                                                if declined > 0 {
                                                    // Say so rather than silently
                                                    // dropping: an advertisement
                                                    // that vanishes without a word
                                                    // is indistinguishable from one
                                                    // that was never sent.
                                                    log.debug(&format!(
                                                        "  {declined} of {} route(s) from {who} not installed (accept-routes={accept}, or not granted)",
                                                        advertised.len()
                                                    ));
                                                }
                                                // ALWAYS restate, including the
                                                // empty case. set_peer_subnets is
                                                // a full restatement of what this
                                                // peer carries, so an empty list
                                                // is how a WITHDRAWAL is applied.
                                                // Skipping it left a withdrawn
                                                // route installed forever: the
                                                // operator ran
                                                // `set advertise-routes ''`, the
                                                // peer stopped advertising, and
                                                // the receiver kept routing
                                                // through it. With an exit node
                                                // that is not a stale route, it
                                                // is a machine with a default
                                                // route pointing into a tunnel
                                                // nobody is carrying.
                                                l3.set_peer_subnets(&pid, &t, &ok).await;
                                                if !ok.is_empty() {
                                                    log.say(&format!(
                                                        "  {} routes via {who}: {}",
                                                        log.paint(Tone::Ok, log.glyph_ok()),
                                                        ok.join(", ")
                                                    ));
                                                }
                                            }
                                        }
                                        Err(e) => log.debug(&log.paint(
                                            Tone::Warn,
                                            &format!("  L3 announce rejected: {e}"),
                                        )),
                                    },
                                    // Transport not installed yet: kept in l3_seen, replayed on ChannelReady.
                                    None => {}
                                }
                            }
                        }
                        Err(e) => log.debug(&format!("  L3 malformed announce: {e}")),
                    }
                }
                // The peer cannot answer our identity challenge (it holds no
                // certificate for its own key, or the challenge named its own
                // key). Identity will not resolve on this link, so the offer
                // hold that waits for it ends now and the offer goes to the
                // normal gate, the same decision the hold reaches on expiry.
                // Without this every code transfer from a device with no
                // identity sat 20 s (RECV_IDENTITY_HOLD_DEADLINE) before its
                // first byte. Only an answer to OUR outstanding nonce counts.
                Some("identity-unavailable") => {
                    let ours = identity_nonces
                        .get(&pid)
                        .map(|(n, _, _)| hex::encode(n))
                        .is_some_and(|n| Some(n.as_str()) == v["nonce"].as_str());
                    // Only the peer the transfer consent names can be
                    // classified: the code ceremony's bound peer, or the active
                    // room peer the operator accepted with -y / a daemon. A room
                    // bystander cannot answer for it, and an unanswered
                    // challenge must stay Pending (hold then fail closed), never
                    // quietly become anonymous.
                    let consented_peer = consented_identity_peer(
                        &conn,
                        &pid,
                        recv_code_path,
                        *recv_pake_done,
                        yes,
                        daemon,
                    ).await;
                    if consented_peer {
                        // A certificate is the only identity fact this answer can
                        // settle. It is the PEER's own link saying it cannot
                        // prove one, so the consent already given (code, -y or
                        // daemon) names this link whether or not the nonce still
                        // matches: a challenge re-issued across a link rebuild
                        // can leave the peer answering an older nonce, and the
                        // old strict match turned that ordering race into a
                        // 20 s Pending hold that refused an allowed transfer.
                        // Identity state only ever becomes anonymous here;
                        // shell still needs an explicit pair grant.
                        let anonymous = conn
                            .link(&pid)
                            .is_some_and(|l| l.identity_state != cap::IdentityState::Resolved);
                        if ours {
                            identity_nonces.remove(&pid);
                            st.pending_proven.lock().unwrap().remove(&pid);
                        }
                        if anonymous {
                            if let Some(l) = conn.link_mut(&pid) {
                                l.identity_state = cap::IdentityState::ExplicitlyUnavailableAnonymous;
                            }
                            log.debug(&format!(
                                "  {pid} cannot prove an identity; explicit transfer consent makes it an anonymous transfer peer"
                            ));
                        }
                    } else if ours {
                        // The challenge was answered, but this is not the
                        // consented peer. Do not let it clear the real peer's
                        // hold or change any identity state.
                        log.debug(&format!(
                            "  ignoring identity-unavailable from non-consented peer {pid}"
                        ));
                    }
                }
                // #30: respond to identity nonce challenge by producing a
                // possession_sig (0x02) over the peer-provided nonce. The
                // challenger verifies and upgrades our binding to Proven.
                // Receive identity is not a mesh-only feature: the reduced
                // dispatch profile needs it to settle code-transfer identity.
                Some("identity-nonce-challenge") => {
                    // #30: shared responder (also used by send_cmd) proves
                    // device-key possession so the challenger upgrades us to Proven.
                    // A challenge that cannot be answered because the link has no
                    // transport is a DROP, and it used to be silent: the challenger
                    // then times out while we look idle, which is exactly the
                    // asymmetry that made an unprovable link invisible.
                    match conn.transport_of(&pid) {
                        Some(t) => ports.identity.respond_to_identity_challenge(&t, &v).await,
                        None => log.say(&format!(
                            "l2: identity challenge received for {pid} but that link has no transport; not answered"
                        )),
                    }
                }
                // #30: received possession-sig from peer after our challenge.
                // Verify, upgrade binding to Proven so capability gates pass.
                // Needed by the dispatch-only Core profile, not just mesh.
                Some("identity-expose") => {
                    log.debug(&format!("identity-expose received on {pid}"));
                    // One proof per link is recorded at a time. A repeat (the
                    // peer answers every re-sent challenge) is not checked
                    // again: the one being recorded decides.
                    if exposing.contains(&pid) {
                        log.debug(&format!(
                            "  identity-expose on {pid} not checked again: its proof is being recorded"
                        ));
                        return Ok(Step::NextPass);
                    }
                    // The check is on the loop and writes nothing. The
                    // provisional identity record (a tmp write, an fsync and
                    // a rename) and the first-identity pin are durable
                    // writes: off the loop, in order (StoreLane). The link is
                    // marked proven, and a held ChannelReady released, only
                    // when the write is done (the store-lane stretch).
                    if let Some(cert) =
                        ports.identity.verify_identity_expose(&conn, &pid, &v, &identity_nonces)
                    {
                        let nonce = identity_nonces.get(&pid).map(|(n, _, _)| *n);
                        let petname = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                        exposing.insert(pid.clone());
                        let (identity, pid) = (ports.identity.clone(), pid.clone());
                        store_lane.write(move || {
                            let record = identity.record_exposed_identity(&pid, &petname, &cert);
                            StoreDone::IdentityExposed { pid, nonce, cert, petname, record }
                        });
                    }
                }
                Some("worker-ports") => {
                    let pid = v["for"].as_str().unwrap_or_default();
                    log.trace(&format!(
                        "[T:CLI] worker-ports handler: looking up key={pid}"
                    ));
                    if let Some(tx) = conn.worker_port_tx.remove(pid) {
                        log.trace(&format!("[T:CLI] worker-ports handler: FOUND key={pid}"));
                        let ports: Vec<u16> = v["ports"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|p| p.as_u64().map(|x| x as u16))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let _ = tx.send(ports);
                    }
                }
                // WireGuard key announcement. Symmetric: whoever hears one
                // configures that peer and answers with its own if it has not
                // already, so two messages converge and neither end waits for
                // the other to move first. This rides the control channel
                // because an out-of-band QUIC stream races with tunlion's own
                // stream acceptor: the first version opened one and both ends
                // hung after creating their interface.
                Some("wg-key") => {
                    let enabled = host
                        .settings_get_str("wireguard")
                        .map(|x| x == "on" || x == "true")
                        .unwrap_or(false);
                    if enabled && ports.daemon.wg_usable() {
                        let peer_pub = v["pubkey"].as_str().unwrap_or_default().to_string();
                        let peer_port = v["port"].as_u64().unwrap_or(0) as u16;
                        let underlay = conn.transport_of(&pid).and_then(|t| t.remote_addr());
                        let peer_overlay = match l3.as_ref() {
                            Some(l) => l.peer_overlay_of(&pid).await,
                            None => None,
                        };
                        let ours = l3
                            .as_ref()
                            .and_then(|l| l.my_addr())
                            .map(|a| a.to_string())
                            .unwrap_or_default();
                        match (underlay, peer_overlay) {
                            (Some(sa), Some(po)) if !peer_pub.is_empty() && peer_port != 0 => {
                                match ports.daemon.wg_local_offer() {
                                    Ok((our_pub, our_port)) => {
                                        // The peer's real endpoint and port are
                                        // no longer needed: WireGuard talks to a
                                        // loopback stand-in and tunlion carries
                                        // the frames, so NAT never sees a
                                        // WireGuard packet.
                                        if let Err(e) = ports.daemon.wg_adopt_peer(
                                            &peer_pub,
                                            &po.to_string(),
                                            &ours,
                                            1380,
                                            sa.ip(),
                                            peer_port,
                                        )
                                        .await
                                        {
                                            log.debug(&format!("  wg: could not adopt peer ({e})"));
                                        } else {
                                            log.say(&format!(
                                                "  {} WireGuard tunnel to {}",
                                                log.paint(Tone::Ok, log.glyph_ok()),
                                                conn.link(&pid)
                                                    .map(|l| l.shown())
                                                    .unwrap_or_default()
                                            ));
                                        }
                                        // Answer once, so the other end can
                                        // adopt us too. claim_attempt makes this
                                        // idempotent across repeats.
                                        if ports.daemon.wg_claim_attempt(&po.to_string()) {
                                            if let Some(t) = conn.transport_of(&pid) {
                                                let _ = t
                                                    .send_control(&json!({
                                                        "type": "wg-key",
                                                        "pubkey": our_pub,
                                                        "port": our_port,
                                                    }))
                                                    .await;
                                            }
                                        }
                                    }
                                    Err(e) => log.debug(&format!("  wg: no local interface ({e})")),
                                }
                            }
                            _ => log.debug(
                                "  wg: key announcement ignored (no direct endpoint or overlay address yet)",
                            ),
                        }
                    }
                }
                // Certificate renewal. Expiry is the only bound this system has,
                // so renewal is also how removal works: an owner that stops
                // renewing evicts a device without needing to reach it.
                Some("identity-cert-renew-request") => {
                    // OWNER SIDE. Only a requester proven on this link: the
                    // certificate is re-signed for the key the link proved.
                    if let Some(link) = conn.link(&pid) {
                        let proven = (link.identity_binding == cap::BindingStrength::Proven)
                            .then_some(link.identity_device_pub)
                            .flatten();
                        match proven {
                            None => {
                                log.debug("  cert renewal refused: requester is not identity-proven on this link");
                                if let Some(t) = conn.transport_of(&pid) {
                                    let _ = t
                                        .send_control(&json!({"type": "identity-cert-renew-error"}))
                                        .await;
                                }
                            }
                            // The decision and the upsert of the renewed
                            // certificate are store reads and a locked
                            // read-modify-write of devices.json with an
                            // fsync: off the loop, in order (StoreLane). The
                            // answer goes out when the write is done (the
                            // store-lane stretch), never before it. One
                            // renewal in flight per device key: a repeat
                            // request is answered by the queued one.
                            Some(device_pub) => {
                                if cert_renewing.insert(device_pub) {
                                    let (identity, pid) = (ports.identity.clone(), pid.clone());
                                    store_lane.write(move || StoreDone::CertRenewed {
                                        outcome: identity.renew_device_cert(&device_pub),
                                        pid,
                                        device_pub,
                                    });
                                }
                            }
                        }
                    }
                }
                Some("identity-cert-renew-ack") => {
                    // REQUESTING SIDE. Adopting writes this device's
                    // certificate record (a durable write): off the loop, in
                    // order (StoreLane). Nothing on the loop waits for it.
                    let (identity, v) = (ports.identity.clone(), v.clone());
                    store_lane.write(move || {
                        identity.adopt_renewed_cert(&v);
                        StoreDone::CertAdopted
                    });
                }
                Some("identity-cert-renew-error") => {
                    // Deliberately quiet and deliberately not fatal. A refusal
                    // may mean "removed", but it may equally mean the peer we
                    // asked is not a primary. Falling out at expiry is the
                    // correct failure direction either way, so we simply keep
                    // the certificate we have and ask again on the next link.
                    log.debug("  peer declined to renew our certificate");
                }
                // Auth key enrollment (challenge/response flow)
                Some("identity-auth-key-enroll-request") => {
                    ports
                        .identity
                        .respond_to_auth_key_enroll_request(&mut *conn, pid.clone(), v.clone())
                        .await;
                }
                Some("identity-auth-key-enroll-response") => {
                    // Daemon receives the enrollment response with possession proofs.
                    // Must have a pending challenge nonce for this peer.
                    ports
                        .identity
                        .handle_auth_key_enroll_response(&mut *conn, pid.clone(), v.clone())
                        .await;
                    // A successful join adds a reconnect secret. Refresh the
                    // daemon's live channel set immediately; waiting for restart
                    // would make the persisted ceiling correct but unreachable.
                    *devices = host.devices_load();
                    // Keep the enrollment channel if we hold it (the arm-gate
                    // owns adding and dropping it) and put the meeting points
                    // first, inside the server's channel cap. This rebuild is
                    // what the next sync carries, so an owner at the cap must
                    // not lose enrollment by enrolling one more device.
                    let enroll = host
                        .user_key()
                        .map(|uk| ports.identity.enroll_channel(&uk.public_key_bytes()))
                        .filter(|ek| sess.channels.contains(ek));
                    sess.channels = crate::session::subscription_order(
                        enroll,
                        ports.identity.fleet_channel(),
                        devices.iter().map(|(_, secret)| host.channel_of(secret)),
                    );
                    sess.invalidate();
                }
                Some("depart") => {
                    // Advisory goodbye: a joined device asks to free its slot NOW.
                    // Verify possession of the claimed device_pub, then mark the
                    // record lapsed immediately. Never load-bearing: if this
                    // message never arrives, the offline budget lapses it anyway.
                    let dpub_hex = v["device_pub"].as_str().unwrap_or_default();
                    let msg = v["msg"].as_str().unwrap_or_default();
                    let sig_hex = v["sig"].as_str().unwrap_or_default();
                    if let (Ok(dpub), Ok(sig)) = (hex::decode(dpub_hex), hex::decode(sig_hex)) {
                        if let (Ok(dpub_arr), Ok(sig_arr)) = (
                            dpub.as_slice().try_into().map(|a: &[u8; 32]| *a),
                            sig.as_slice().try_into().map(|a: &[u8; 64]| *a),
                        ) {
                            // The message must be EXACTLY the depart text for
                            // this key (rebuilt here, never trusted from the
                            // wire); a valid signature over anything else is a
                            // different statement and must not lapse the device.
                            if let Err(why) = ports.identity.verify_depart(&dpub_arr, msg, &sig_arr)
                            {
                                log.say(&format!(
                                    "{} refused a depart request from {pid}: {why}",
                                    log.paint(Tone::Warn, "!")
                                ));
                            } else {
                                // A locked read-modify-write of devices.json
                                // with an fsync: off the loop, in order
                                // (StoreLane). The ack goes out when it is
                                // done, as before.
                                let (store, pid) = (ports.store.clone(), pid.clone());
                                store_lane.write(move || StoreDone::Departed {
                                    name: store.mark_lapsed_now(&dpub_arr),
                                    pid,
                                });
                            }
                        }
                    }
                }
                // Owner-signed mesh roster push (v1, display-only). Verify
                // against the owner key held in OUR device certificate (the
                // issuer), accept only a newer (epoch, valid_until), store for
                // `devices` to render. The roster NEVER feeds an authorization
                // decision, so a failed receipt (bad sig / wrong owner / replay /
                // expired) is a silent no-op, logged at debug only.
                // Owner-signed grants about THIS device (fleet trust). Judged by
                // filament_cap::fleet_grants::judge_grant_set: the owner key we
                // already hold, our own device key as target, unexpired, newer
                // than what we hold. Kept apart from the capability store.
                // This device's local fleet.owner_grants decides what applies:
                // `off` refuses the set outright; nothing in the message can
                // change that setting.
                Some("fleet-grants") => {
                    // Judged against this device's certificate and, on
                    // accept, stored (a durable write): both off the loop, in
                    // order with the roster writes (StoreLane). The loop only
                    // reports the outcome (StoreDone::FleetGrantsStored).
                    let (identity, host, v, now, pid) =
                        (ports.identity.clone(), host.clone(), v.clone(), identity::now_secs(), pid.clone());
                    store_lane.write(move || {
                        let epoch = v["epoch"].as_u64().unwrap_or(0);
                        let outcome = identity.local_device_cert().map(|cert| {
                            identity
                                .verify_and_store_fleet_grants(&v, &cert.user_pub, &cert.device_pub, now)
                                .map(|j| {
                                    // The set is kept whole (its signature
                                    // covers it); entries the local
                                    // fleet.owner_grants does not allow are
                                    // ignored at every use. Say which.
                                    let policy = host.fleet_owner_grant_policy();
                                    let mut ignored: Vec<String> = v["grants"]
                                        .as_array()
                                        .into_iter()
                                        .flatten()
                                        .filter_map(|g| g["cap"].as_str())
                                        .filter(|c| !policy.applies(c))
                                        .map(str::to_string)
                                        .collect();
                                    ignored.sort();
                                    ignored.dedup();
                                    (j, ignored, policy.as_str())
                                })
                                .map_err(|e| e.to_string())
                        });
                        StoreDone::FleetGrantsStored { pid, epoch, outcome }
                    });
                }
                Some("roster") => {
                    // A newer roster is stored (a tmp write, an fsync and a
                    // rename) before it counts: off the loop, in order
                    // (StoreLane). What it means for the loop is applied when
                    // the write is done. The certificate it is checked
                    // against is read there too.
                    let (identity, v, now) = (ports.identity.clone(), v.clone(), identity::now_secs());
                    store_lane.write(move || StoreDone::RosterStored {
                        epoch: v["epoch"].as_u64().unwrap_or(0),
                        // No certificate here: nothing to check it against,
                        // and nothing is stored (as before).
                        result: match identity.local_device_cert() {
                            Some(cert) => identity
                                .verify_and_store_roster(&v, &cert.user_pub, now)
                                .map_err(|e| e.to_string()),
                            None => Ok(false),
                        },
                    });
                }
                _ if !conn.links.contains_key(&pid) => {}
                // A peer whose pair-proof FAILED here (forgotten, or never
                // paired) and that has proven no other identity since: refuse
                // every shell-class open with that fact, ahead of the serving
                // and capability arms below. Those would answer "serving is off"
                // or "no grant", and either sends the user to a fix that cannot
                // apply to a device this machine does not know.
                Some(
                    ty @ ("exec-open" | "pty-open" | "l2-open" | "mount-open" | "ssh-sign-request"
                    | "shell-bootstrap"),
                ) if unrecognized_pids.contains(&pid)
                    && conn.link(&pid).is_some_and(|l| l.verified_name.is_none()) =>
                {
                    log.say(&format!(
                        "l2: {ty} refused: the peer is not a device recognized here"
                    ));
                    if let Some(t) = conn.transport_of(&pid) {
                        let refusal =
                            crate::refusal::Refusal::new(crate::refusal::Code::Unrecognized, None);
                        if ty == "shell-bootstrap" {
                            let mut f = json!({
                                "type": "shell-bootstrap-deny",
                                "reason": refusal.reason,
                            });
                            refusal.annotate(&mut f);
                            let _ = t.send_control(&f).await;
                        } else if let Some(sid) = v["sid"].as_u64() {
                            let mut f =
                                json!({ "type": "l2-close", "sid": sid, "err": refusal.reason });
                            refusal.annotate(&mut f);
                            let _ = t.send_control(&f).await;
                        }
                    }
                    return Ok(Step::NextPass);
                }
                // Warm-reuse liveness: the acceptor confirmed a stream WE initiated
                // (a warm `open`) is connected end to end. Route it to the mux so
                // verify_first_frame passes even for a client-speaks-first service
                // (HTTP, DB clients) that sends no bytes until we do, instead of the
                // verify window expiring and a HEALTHY link being dropped as a zombie
                // (which made every warm `forward` fall to a cold link). See
                // l2::Mux::on_open_ack.
                // NOT gated on `l2_enabled`, for the reason spelled out on the
                // `l2-close` arm just below: `l2_enabled` answers "will I ACCEPT
                // inbound opens", and an ack is the peer ANSWERING an open WE sent.
                // The gate was applied here anyway, so on a delegate daemon (L2 off
                // unless it serves shells) a warm `forward` to a client-speaks-first
                // service never heard its ack, the verify window expired, and a
                // healthy link was dropped as a zombie and replaced by a cold one.
                // Same defect as the `l2-close` guard in handle_forward_open, one
                // arm away; the mux only acts on an ack for a sid it opened.
                // The peer's receive loop says what its end of this link is:
                // remember whether it is the device's daemon, so warm reuse
                // places requests only on its daemon's link (link_manager::
                // serves_requests). Routing only: it grants nothing.
                Some("caps") => conn.note_peer_caps(&pid, &v),
                // `reach` liveness: answer a peer's ping on this link, and wake
                // our own waiting probe when its pong comes back. Not gated on
                // L2: it opens nothing and only proves this end is here.
                Some("reach-ping") => {
                    if let Some(t) = conn.transport_of(&pid) {
                        log.debug(&format!(
                            "reach-pong start pid={pid} incoming={event_source:?} outgoing={:?}",
                            t.source_id(),
                        ));
                        let result = t.send_control(&crate::daemon_ctl::liveness_pong(&v)).await;
                        log.debug(&format!("reach-pong sent pid={pid} result={result:?}"));
                    } else {
                        log.debug(&format!("reach-pong not sent pid={pid}: no current transport"));
                    }
                }
                Some("reach-pong") => {
                    // Only THIS loop's registry, bound to the link the pong
                    // actually arrived on and the peer that link names. A pong
                    // on another engine's link cannot complete this probe.
                    ports.daemon.reach_pong(&conn, &pid, &v).await;
                }
                Some("l2-open-ack") => {
                    if let Some(sid) = l2::wire_sid(&v) {
                        if let Some(mux) = l2_muxes.get(&pid) {
                            mux.on_open_ack(sid).await;
                        }
                    }
                }
                // L2 (ssh/TCP tunnel) acceptor. Opt-in (TUNLION_L2=1). The
                // capability gate is the proof-verified `trusted` flag on this
                // link (placeholder for L1-a caps); localhost-only is enforced in
                // accept_control. A non-trusted or non-loopback open is refused.
                // `l2_enabled` answers "will I ACCEPT inbound stream opens", which
                // is the right gate for `l2-open` and the WRONG one for
                // `l2-close`. A close is the peer answering a stream WE opened, and
                // a node that accepts no inbound opens still opens outbound ones.
                // Gating both on it meant a refusal ("shell capability not
                // granted") was silently discarded by the very client that asked,
                // which then waited out its 2500ms verify window, declared the link
                // a zombie, and fell through to a 45s cold establish that reported
                // "can't reach". The answer had arrived in milliseconds.
                // `l2-open` stays gated; the body already no-ops the authorization
                // check for a close.
                Some("l2-close") | Some("l2-open")
                    if *l2_enabled || v["type"].as_str() == Some("l2-close") =>
                {
                    // A warm exec's refusal/expiry arrives as `l2-close` for
                    // its sid. Hand the FULL frame to the initiator waiter
                    // BEFORE `on_close` retires the stream, so the CLI can
                    // render the same code/as/reinvite remedy a cold exec does
                    // instead of only the bare reason. Data frames are separate,
                    // and a warmer with no waiter ignores this.
                    if v["type"].as_str() == Some("l2-close") {
                        if let (Some(mux), Some(sid)) =
                            (l2_muxes.get(&pid), l2::wire_sid(&v))
                        {
                            mux.on_exec_initiator_frame(sid, v.clone()).await;
                        }
                    }
                    if let Some(task) = crate::recv::servers::open_forward(
                        &ports,
                        host.as_ref(),
                        &mut *conn,
                        pid.clone(),
                        &v,
                        &shell_policy,
                        &mut *l2_muxes,
                        *l2_enabled,
                        &mut *parked_opens,
                    )
                    .await
                    {
                        cleanup.tasks.push(task);
                    }
                }
                // Seamless-shell bootstrap (acceptor). Opt-in (TUNLION_L2=1).
                // DENY-BY-DEFAULT: install the initiator's managed pubkey ONLY
                // when the link is proof-verified (`trusted`) AND the proven
                // device holds the NEW `shell` capability, distinct from
                // `transfer`, so pairing for file transfer never yields a shell.
                // The write happens only here (over the authenticated channel)
                // into a clearly-marked, removable authorized_keys block.
                // Warm-bootstrap (INITIATOR side): the peer answered a
                // `shell-bootstrap` we relayed over its warm link for a `tunlion
                // ssh`. Complete the stashed reply socket(s) for this pid; the
                // client then pins these host keys and skips the cold establish.
                #[cfg(unix)]
                Some("shell-bootstrap-ack") => {
                    let reply = json!({
                        "ok": true,
                        "hostkeys": v["hostkeys"].clone(),
                        "user": v["user"].clone(),
                        "sshd": v["sshd"].clone(),
                    });
                    ports
                        .daemon
                        .complete_warm_bootstrap(&conn, &pid, &reply)
                        .await;
                }
                #[cfg(unix)]
                Some("shell-bootstrap-deny") => {
                    let reply = json!({
                        "ok": false,
                        "err": v["reason"].as_str().unwrap_or("shell bootstrap denied"),
                    });
                    ports
                        .daemon
                        .complete_warm_bootstrap(&conn, &pid, &reply)
                        .await;
                }
                // #268: an `l2-open` arriving while L2 is OFF used to fall
                // through and be IGNORED. The initiator has already committed a
                // client to that stream, so it waits for an answer that is never
                // coming: measured cross-machine, curl hung for its full 25s
                // timeout while tunlion printed nothing at either end.
                //
                // `shell-bootstrap` directly below already refuses explicitly in
                // this exact state. The tunnel open, which is the more common
                // path (`forward`, `netcat`, ssh), did not, so the two disagreed
                // about whether "off" is something you say or something you
                // silently do.
                //
                // `on_close` turns this into OpenOutcome::Refused with the reason
                // (#206), so the client gets a clean, immediate, explained close
                // instead of a hang.
                Some("l2-open") if !*l2_enabled => {
                    if let (Some(t), Some(sid)) = (conn.transport_of(&pid), l2::wire_sid(&v)) {
                        let refusal =
                            serving_off_refusal(&conn, &pid, crate::refusal::Code::TunnelOff);
                        let _ = t.send_control(&refusal.close_frame(sid)).await;
                    }
                    return Ok(Step::NextPass);
                }
                // NOTE: keep this arm ABOVE the `#[cfg(unix)]` comment block
                // below. That attribute belongs to `shell-bootstrap`, and an
                // outer attribute binds to the NEXT arm regardless of any
                // comments in between: inserting here originally compiled this
                // refusal out on Windows AND silently made the shell-bootstrap
                // deny unconditional there. Found in review, not by the compiler,
                // because both outcomes still build.
                // Shell serving is OFF here. Without this arm the message falls
                // through the match and the acceptor says NOTHING, so the caller
                // can only time out: `tunlion shell X --ssh` burned its full
                // bootstrap deadline and then guessed, while plain
                // `tunlion shell X` printed the reason immediately. The refusal
                // exists; only this path failed to send it. Measured across three
                // machines, not inferred.
                #[cfg(unix)]
                Some("shell-bootstrap") if !*l2_enabled => {
                    if let Some(t) = conn.transport_of(&pid) {
                        let refusal =
                            serving_off_refusal(&conn, &pid, crate::refusal::Code::ShellOff);
                        let mut f = json!({
                            "type": "shell-bootstrap-deny",
                            "reason": refusal.reason,
                        });
                        refusal.annotate(&mut f);
                        let _ = t.send_control(&f).await;
                    }
                    return Ok(Step::NextPass);
                }
                #[cfg(feature = "ssh-bootstrap")]
                Some("shell-bootstrap") if *l2_enabled => {
                    let Some(t) = conn.transport_of(&pid) else {
                        crate::conn::dropped_no_transport(log.as_ref(), &pid, "shell-bootstrap");
                        return Ok(Step::NextPass);
                    };
                    // #30 GAP 2 (shell): honor the pending_proven hold. If a
                    // possession-sig challenge is still in flight for this peer
                    // and the binding is not yet Proven, do NOT refuse on
                    // Inferred: the identity-expose that flips us to Proven is a
                    // SEPARATE event this single-consumer loop must process, so
                    // blocking inline would deadlock. Re-inject the bootstrap
                    // shortly and let the loop drain. The hold entry clears on
                    // Proven OR at the 3s deadline, so this self-terminates and
                    // the re-injected bootstrap is then decided for real.
                    if host.cap_authoritative() {
                        let challenge_in_flight =
                            st.pending_proven.lock().unwrap().contains_key(&pid);
                        let proven = conn
                            .link(&pid)
                            .map(|l| l.identity_binding == cap::BindingStrength::Proven)
                            .unwrap_or(false);
                        if challenge_in_flight && !proven {
                            let rtx = tx.clone();
                            let rpid = pid.clone();
                            let rv = v.clone();
                            let rsource = event_source;
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                let _ = rtx.send(
                                    DeferredControl { value: rv, source: rsource }
                                        .into_event(&rpid),
                                );
                            });
                            return Ok(Step::NextPass);
                        }
                    }
                    // Bootstrap asks the same core gate as exec, PTY and the
                    // certificate signer, including authenticated legacy pairs.
                    let (dev, inputs) = crate::shell_gate::gather_shell_gate_inputs(
                        &mut *conn, &pid, &shell_policy, cap::CAP_SHELL,
                    );
                    let granted = match crate::shell_gate::ssh_gate_decision(&inputs, host.as_ref()) {
                        Ok(()) => cap::GateDecision::Allow,
                        Err(cap_reason) => cap::GateDecision::Deny { cap_reason },
                    };
                    if !granted.allowed() {
                        let who = dev.as_deref().unwrap_or("<unverified>");
                        log.say(&format!(
                            "l2: shell bootstrap refused: {who}: {}",
                            granted.deny_reason("no shell cap / untrusted")
                        ));
                        host.enqueue_request_if_requestable(who, "shell");
                        let cap_reason = granted.deny_reason("");
                        let peer_dev = conn.link(&pid).and_then(|l| l.identity_device_pub);
                        let refusal = crate::refusal::Refusal::from_shell_gate(
                            host.cert_forgotten_for(peer_dev.as_ref()),
                            host.cert_revoked_for(peer_dev.as_ref()),
                            dev.as_deref()
                                .map(|n| host.device_capability_denied(n, "shell"))
                                .unwrap_or(false),
                            (!cap_reason.is_empty()).then_some(cap_reason),
                            dev.clone(),
                        );
                        let mut f = json!({
                            "type": "shell-bootstrap-deny",
                            "reason": refusal.reason,
                        });
                        refusal.annotate(&mut f);
                        let _ = t.send_control(&f).await;
                        return Ok(Step::NextPass);
                    }
                    let device = dev.unwrap();
                    // CERT MODE: `shell --ssh` with the local CA authenticates with
                    // a short-lived certificate, so the requesting side asks for
                    // HOST KEYS ONLY and nothing is written to authorized_keys. The
                    // capability gate above is unchanged (a cert request is still a
                    // shell-class request); only the permanent key install is
                    // skipped. Absent flag = the historical install path, so older
                    // initiators keep working byte-for-byte.
                    let cert_only = v.get("cert").and_then(|c| c.as_bool()).unwrap_or(false);
                    let pubkey = v["pubkey"].as_str().unwrap_or_default().to_string();
                    // M-3 (authorized_keys injection): a single, well-formed key
                    // line ONLY. validate_pubkey rejects interior newlines / CR /
                    // control chars and multi-line payloads, so a trusted+shell
                    // peer can't inject extra authorized_keys lines. Enforced here
                    // AND again inside install_authorized_key (defense in depth).
                    if cert_only {
                        let hostkeys = host.ssh_host_pubkeys();
                        let login = host.serving_user().unwrap_or_else(|| "root".into());
                        let ssh_port = v["ssh_port"]
                            .as_u64()
                            .and_then(|n| u16::try_from(n).ok())
                            .unwrap_or(22);
                        let sshd = sshd_listening(ssh_port).await;
                        log.say(&format!(
                            "l2: shell (cert) granted to '{device}', no key installed"
                        ));
                        let _ = t
                            .send_control(&json!({
                                "type": "shell-bootstrap-ack",
                                "hostkeys": hostkeys,
                                "user": login,
                                "sshd": sshd,
                                "ssh_port": ssh_port,
                                "cert": true
                            }))
                            .await;
                        return Ok(Step::NextPass);
                    }
                    let pubkey = match authkeys_managed::validate_pubkey(&pubkey) {
                        Ok(k) => k,
                        Err(e) => {
                            log.say(&format!(
                                "l2: shell bootstrap refused: malformed pubkey from '{device}': {e}"
                            ));
                            let _ = t
                                .send_control(&json!({
                                    "type": "shell-bootstrap-deny",
                                    "reason": "malformed pubkey"
                                }))
                                .await;
                            return Ok(Step::NextPass);
                        }
                    };
                    match host.install_authorized_key(&device, &pubkey) {
                        Ok(()) => {
                            let hostkeys = host.ssh_host_pubkeys();
                            let login = host.serving_user().unwrap_or_else(|| "root".into());
                            // Tell the initiator whether an sshd is actually
                            // listening on the port `tunlion shell --ssh` will dial here,
                            // so it can fail fast with a clear message instead of
                            // spawning ssh into a refused/black-holed connection.
                            let ssh_port = v["ssh_port"]
                                .as_u64()
                                .and_then(|n| u16::try_from(n).ok())
                                .unwrap_or(22);
                            let sshd = sshd_listening(ssh_port).await;
                            log.say(&format!(
                                "l2: shell granted to '{device}', installed managed key (tunlion-managed block)"
                            ));
                            let _ = t
                                .send_control(&json!({
                                    "type": "shell-bootstrap-ack",
                                    "hostkeys": hostkeys,
                                    "user": login,
                                    "sshd": sshd,
                                    "ssh_port": ssh_port
                                }))
                                .await;
                        }
                        Err(e) => {
                            log.say(&format!(
                                "l2: shell bootstrap install failed for '{device}': {e}"
                            ));
                            let _ = t
                                .send_control(&json!({
                                    "type": "shell-bootstrap-deny",
                                    "reason": "install failed"
                                }))
                                .await;
                        }
                    }
                }
                #[cfg(not(feature = "ssh-bootstrap"))]
                Some("shell-bootstrap") if *l2_enabled => {
                    if let Some(t) = conn.transport_of(&pid) {
                        let _ = t
                            .send_control(&json!({
                                "type": "shell-bootstrap-deny",
                                "reason": "ssh bootstrap is not available in this build",
                            }))
                            .await;
                    }
                    return Ok(Step::NextPass);
                }
                // web-shell (browser terminal): spawn a login shell in a PTY and
                // bridge it to a sid stream. Same deny-by-default gate as
                // shell-bootstrap, a PTY is a superset of ssh-key access, so it
                // reuses the `shell` cap / --shell policy and requires `trusted`.
                Some("pty-open") => {
                    crate::recv::servers::shell::open_pty(
                        &ports,
                        &mut *conn,
                        pid.clone(),
                        &v,
                        &shell_policy,
                        &shell_user,
                        &mut *l2_muxes,
                        &mut *pty_bindings,
                        *l2_enabled,
                        &mut *parked_opens,
                    )
                    .await;
                }
                // Warm exec, INITIATOR side: the daemon opened an exec over an
                // existing link from a sibling CLI process. Route the answers
                // back by sid to the mux's per-stream waiter, exactly as data
                // frames route to their pipes. A frame for no in-flight warm
                // exec is dropped, never mistaken for a served session's.
                Some("exec-open-ack") | Some("exec-close") | Some("exec-alive-ack") => {
                    if let (Some(mux), Some(sid)) = (l2_muxes.get(&pid), l2::wire_sid(&v)) {
                        mux.on_exec_initiator_frame(sid, v.clone()).await;
                    }
                    return Ok(Step::NextPass);
                }
                // `link-revoked` names no sid. Tell every in-flight warm exec on
                // THIS link, so each fails loudly instead of waiting for an exit
                // status that will never arrive. Other consumers (send, a served
                // session) keep their existing handling.
                Some("link-revoked") => {
                    // Recorded where every warm exec on this link reads it, and
                    // only then acknowledged (see `answer_link_revoked`).
                    let answer = l2::mux::answer_link_revoked(
                        l2_muxes.get(&pid),
                        conn.reply_transports(&pid, event_source),
                        &v,
                    )
                    .await;
                    log.debug(&format!(
                        "link-revoked from {pid}: {} (nonce {})",
                        answer.describe(),
                        v["nonce"].as_str().unwrap_or("none")
                    ));
                    return Ok(Step::NextPass);
                }
                // Remote command execution: parse, shell-gate, direct-spawn
                // and serve. The module sends its own ack/close/refusal
                // replies; the arm only resolves the transport and the mux.
                // The initiator of a served exec: still there (`exec-alive`),
                // or forwarding its user's Ctrl-C (`exec-signal`). Routed only
                // through THIS peer's mux, by sid, so it can reach nothing but
                // a session this same peer opened.
                Some("exec-alive") | Some("exec-signal") | Some("exec-credit") => {
                    // Output grants ride `exec-credit` and every heartbeat;
                    // they feed the served session's output pumps directly.
                    if let (Some(mux), Some(sid)) = (l2_muxes.get(&pid), l2::wire_sid(&v)) {
                        mux.on_exec_credit(sid, &v).await;
                    }
                    if let (Some(mux), Some(sid), Some(msg)) = (
                        l2_muxes.get(&pid),
                        l2::wire_sid(&v),
                        crate::l2::mux::ExecCtl::from_frame(&v),
                    ) {
                        // Answer a heartbeat on the link it came in on: the
                        // initiator holds the session to these answers, so a
                        // daemon killed outright is noticed within seconds
                        // instead of when the transport finally times out.
                        let live = mux.exec_control(sid, msg).await;
                        if live && msg == crate::l2::mux::ExecCtl::Alive {
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&json!({ "type": "exec-alive-ack", "sid": sid }))
                                    .await;
                            }
                        }
                    }
                    return Ok(Step::NextPass);
                }
                Some("exec-open") => {
                    ports
                        .servers
                        .open_exec(
                            &mut *conn,
                            pid.clone(),
                            &v,
                            &shell_policy,
                            &shell_user,
                            &mut *l2_muxes,
                            *l2_enabled,
                            &mut *parked_opens,
                        )
                        .await;
                    return Ok(Step::NextPass);
                }
                // Directory sync: admission (bounds + transfer gate) is the
                // peerloop endpoint; the CLI still parks a deny and serves the
                // stateful protocol. Not gated on l2_enabled: it is a transfer,
                // admitted by the same capability a file-offer from this peer
                // would be, and parked on an unproven-identity deny like the
                // shell-class opens.
                Some("sync-open") => {
                    if stop.is_cancelled() {
                        return Ok(Step::NextPass);
                    }
                    if conn.transport_of(&pid).is_none() {
                        crate::conn::dropped_no_transport(log.as_ref(), &pid, "sync-open");
                        return Ok(Step::NextPass);
                    }
                    if let Some((sid, task)) = crate::recv::servers::dispatch_open_sync(
                        &ports,
                        host.as_ref(),
                        &mut *conn,
                        &pid,
                        &v,
                        &mut *l2_muxes,
                        &dir,
                        &mut *parked_opens,
                    )
                    .await
                    {
                        sync_tasks
                            .track_sync_task(pid.clone(), sid, task, log.as_ref())
                            .await;
                    }
                    return Ok(Step::NextPass);
                }
                Some("ssh-sign-request") if !*l2_enabled => {
                    if let (Some(t), Some(sid)) = (conn.transport_of(&pid), v["sid"].as_u64()) {
                        let _ = t
                            .send_control(&json!({
                                "type": "l2-close",
                                "sid": sid,
                                "err": crate::refusal::SHELL_OFF_REASON,
                            }))
                            .await;
                    }
                    return Ok(Step::NextPass);
                }
                // SSH certificate signing: parse, shell-gate (third path),
                // clamp, sign, reply. Pure control round trip (no stream);
                // the handler sends its own cert/refusal replies.
                Some("ssh-sign-request") => {
                    let Some(t) = conn.transport_of(&pid) else {
                        crate::conn::dropped_no_transport(log.as_ref(), &pid, "ssh-sign-request");
                        return Ok(Step::NextPass);
                    };
                    ports
                        .servers
                        .ssh_sign(&mut *conn, &pid, t, &v, &shell_policy, &mut *parked_opens)
                        .await;
                    return Ok(Step::NextPass);
                }
                // `mount-open` is an OPEN, not a capability question. It must
                // be answered even when the L2 acceptor is off; otherwise the
                // initiator waits for a close that never arrives. This arm is
                // deliberately not gated on `l2_enabled`.
                Some("mount-open") if !*l2_enabled => {
                    refuse_unserved_open(
                        &conn,
                        &pid,
                        &v,
                        "mount serving is off in this core profile",
                    )
                    .await;
                    return Ok(Step::NextPass);
                }
                #[cfg(not(feature = "mount-server"))]
                Some("mount-open") => {
                    // The frame vocabulary stays in the common receive loop,
                    // but a reduced build has no mount endpoint to admit it.
                    refuse_unserved_open(
                        &conn,
                        &pid,
                        &v,
                        "mount server is not available in this build",
                    )
                    .await;
                    return Ok(Step::NextPass);
                }
                #[cfg(feature = "mount-server")]
                Some("mount-open") if *l2_enabled => {
                    // The endpoint returns the serving task so a future driver
                    // can join it; binding and dropping it here is today's
                    // detached behaviour, unchanged.
                    if let Some(task) = crate::mount::handle_mount_open(
                        &mut *conn,
                        &pid,
                        &v,
                        &mut *l2_muxes,
                        &ports.daemon.fleet_share_root(),
                    )
                    .await
                    {
                        cleanup.tasks.push(task);
                    }
                    return Ok(Step::NextPass);
                }
                Some("pty-resize") if *l2_enabled => {
                    let Some(sid) = l2::wire_sid(&v) else {
                        return Ok(Step::NextPass);
                    };
                    let cols = v["cols"].as_u64().unwrap_or(80) as u16;
                    let rows = v["rows"].as_u64().unwrap_or(24) as u16;
                    // #4: resize the persistent session bound to this sid (not a
                    // link-local serve_pty). Falls back to the mux resizer if the
                    // sid isn't a known session binding (defensive).
                    #[cfg(feature = "pty-server")]
                    crate::recv::servers::shell::pty_resize(
                        &ports,
                        &pid,
                        &v,
                        &mut *l2_muxes,
                        &mut *pty_bindings,
                    )
                    .await;
                }
                // #4: explicit end of a persistent PTY session (the ✕ / unmount).
                // Distinct from a bare channel drop, which only DETACHES. Kills the
                // shell and removes the session so a later open spawns fresh.
                Some("pty-close") if *l2_enabled => {
                    #[cfg(feature = "pty-server")]
                    crate::recv::servers::shell::pty_close(
                        &ports,
                        &pid,
                        &v,
                        &l2_muxes,
                        &mut *pty_bindings,
                    )
                    .await;
                }
                // Client confirmed the protocol version advertised in mount-open-ack.
                // The server is already running in that version; this control is
                // received and consumed here to prevent it from hitting the catch-all.
                Some("mount-cap-ack") if *l2_enabled => {}
                Some("brb") => {
                    // C21: the peer announces a benign absence (mobile file
                    // picker suspends the tab). Hold the line that long.
                    let ttl = v["ttl"].as_u64().unwrap_or(120).min(300);
                    conn.rejoin.away =
                        Some((pid.clone(), Instant::now() + Duration::from_secs(ttl)));
                    let n = conn.link_presence(&pid, Presence::Away);
                    log.say(&conn.roster(
                        &pid,
                        "●",
                        Tone::Warn,
                        "away, choosing a file · holding the line",
                        &n,
                    ));
                }
                Some("back") => {
                    let was_away = conn.is_away(&pid);
                    conn.note_alive(&pid);
                    if was_away {
                        let n = conn.link_presence(&pid, Presence::Ready);
                        log.say(&conn.roster(&pid, log.glyph_ok(), Tone::Ok, "back", &n));
                    }
                }
                // C30 phase 3: a state ping proves the peer is alive, clear
                // any away-mark (the receiver side has no sender corrections).
                Some("state") => {
                    let was_away = conn.is_away(&pid);
                    conn.note_alive(&pid);
                    if was_away {
                        let n = conn.link_presence(&pid, Presence::Ready);
                        log.say(&conn.roster(&pid, log.glyph_ok(), Tone::Ok, "back", &n));
                    }
                }
                Some("pair-keep") => {
                    let sec = v["secret"].as_str().unwrap_or_default().to_string();
                    if sec.len() == 64 {
                        // A secret is remembered ONLY from the peer whose code
                        // ceremony confirmed on this receive: `--remember` means
                        // "remember the device I typed the code from", so the
                        // SPAKE2-bound peer is the only one it can name. Any other
                        // link (a room peer, a second candidate, a link whose DTLS
                        // the signaling server chose) is refused. And the secret
                        // always lands in a NEW record: a peer can never re-key
                        // an existing device by naming it.
                        let ceremony_peer = recv_code_path
                            && *recv_pake_done
                            && conn.holds_code_authority(&pid).await;
                        let kept = match (&remember, ceremony_peer) {
                            (Some(name), true) => match ports.store.devices_store_remembered(name, &sec) {
                                Ok(stored) => {
                                    ports
                                        .env
                                        .remember_stored
                                        .store(true, std::sync::atomic::Ordering::Relaxed);
                                    log.say(&format!(
                                        "remembered this device as '{stored}', future sends auto-accept after proof"
                                    ));
                                    true
                                }
                                Err(e) => {
                                    log.say(
                                        &log.paint(Tone::Warn, &format!("  not remembered: {e}")),
                                    );
                                    false
                                }
                            },
                            (Some(_), false) => {
                                log.critical(&log.paint(
                                    Tone::Warn,
                                    "ignored a remember offer from a peer that is not this code's sender",
                                ));
                                false
                            }
                            (None, _) => {
                                log.say(
                                    "(sender offered to be remembered; re-run with --remember <name> to keep it)",
                                );
                                false
                            }
                        };
                        // C27: answer either way, a declined sender discards
                        // its half instead of waving at a dead meeting point.
                        if let Some(t) = conn.transport_of(&pid) {
                            t.send_control(&json!({ "type": "pair-keep-ack", "ok": kept }))
                                .await
                                .ok();
                        }
                    }
                }
                Some("pair-proof") => {
                    // The proof is matched against the store as it is NOW: a
                    // secret `devices forget` removed must stop proving at once,
                    // not at the next daemon start.
                    let gone = ports.daemon.prune_to_store(&mut *devices);
                    if !gone.is_empty() {
                        revoked_secrets.extend(gone);
                        *revocation_sweep_now = true;
                    }
                    let mac = v["mac"].as_str().unwrap_or_default();
                    let peer_uid = conn
                        .link(&pid)
                        .and_then(|l| l.uid.clone())
                        .unwrap_or_default();
                    let fps = match conn.link(&pid) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    let Some((my_fp, their_fp)) = fps else {
                        log.debug("pair-proof received before fingerprints known, ignoring");
                        return Ok(Step::NextPass);
                    };
                    // #9: pair secrets are symmetric, our own install holds
                    // every secret we do, so a same-host process could prove
                    // "pop2" and tunnel callers into the WRONG machine. Refuse.
                    let hit = if host.is_self_uid(&conn.my_uid, Some(peer_uid.as_str())) {
                        log.debug("pair-proof from our own install, refusing (self-connect)");
                        None
                    } else {
                        devices.iter().find(|(_, s)| {
                            proof_for(s, &peer_uid, &peer_uid, &conn.my_uid, &my_fp, &their_fp)
                                == mac
                        })
                    };
                    let ok = if let Some((n, secret)) = hit {
                        if let Some(l) = conn.link_mut(&pid) {
                            l.trusted = true;
                            l.verified_name = Some(n.clone());
                            l.expected_secret = Some((n.clone(), secret.clone()));
                            crate::identity::resolve_peer_identity(l);
                        }
                        // #39: identity just RESOLVED on the WebRTC/relay path — verified_name
                        // is set above and resolve_peer_identity populated device_pub. This is
                        // the resolution point for NON-direct links (ChannelReady fired before
                        // this); the direct path resolves at DirectReady adoption instead. Issue
                        // the possession challenge here so the link reaches Proven (fleet
                        // auto-trust is Proven-gated), authoritative only. The helper is
                        // idempotent — if DirectReady already challenged this pid the call is a
                        // no-op and does not clobber the in-flight nonce. The transport exists by
                        // construction (this handler was reached by a control message on it).
                        if host.cap_authoritative() {
                            let needs_proven = conn
                                .link(&pid)
                                .map(|l| {
                                    l.identity_device_pub.is_some()
                                        && l.identity_binding != cap::BindingStrength::Proven
                                })
                                .unwrap_or(false);
                            if needs_proven {
                                if let Some(t) = conn.transport_of(&pid) {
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
                                    log.debug(&format!(
                                        "  identity challenge sent to {pid} at pair-proof (universal expose, WebRTC/relay path)"
                                    ));
                                    let hold_pending = st.pending_proven.clone();
                                    let hold_pid = pid.clone();
                                    tokio::spawn(async move {
                                        tokio::time::sleep(PROVEN_CHALLENGE_DEADLINE).await;
                                        hold_pending.lock().unwrap().remove(&hold_pid);
                                    });
                                }
                            }
                        }
                        log.say(&format!("identity verified: '{n}' (auto-accepting)"));
                        unrecognized_pids.remove(&pid);
                        true
                    } else {
                        // Remembered for the open guard above; links gone since
                        // are dropped from the set here so it cannot grow.
                        unrecognized_pids.retain(|p| conn.links.contains_key(p));
                        unrecognized_pids.insert(pid.clone());
                        // CRITICAL, a security verdict the user must see (-q too).
                        log.critical(&log.paint(
                            Tone::Warn,
                            "pair-proof FAILED verification, treating peer as untrusted",
                        ));
                        false
                    };
                    // C27: tell the prover the verdict, a rejected prover
                    // learns we never met and stops claiming acquaintance.
                    if let Some(t) = conn.transport_of(&pid) {
                        t.send_control(&json!({ "type": "pair-proof-ack", "ok": ok }))
                            .await
                            .ok();
                    }
                }
                Some("pair-intro") => {
                    // No authorization happens before the trusted/same-owner/
                    // not-introduced checks and the store write below. A raw
                    // payload name must never clear a revocation.
                    // C19/C20: only a fingerprint-verified known device may
                    // vouch new trust into this store. "Verified" means the
                    // link resolved to one of OUR records by its pair secret
                    // (`verified_name`), and that record was paired directly:
                    // a device that was itself introduced cannot introduce in
                    // turn, so a vouch is always one hop from a device the
                    // owner paired. The vouched secret always becomes a NEW
                    // record (suffixed on a name clash, refused if any record
                    // already holds that secret): a hub can never re-key an
                    // existing device and inherit its grants by naming it.
                    let trusted = conn.link(&pid).map(|l| l.trusted).unwrap_or(false);
                    let iname = v["name"].as_str().unwrap_or_default().to_string();
                    let isec = v["secret"].as_str().unwrap_or_default().to_string();
                    let hub = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                    let hub_record = conn.link(&pid).and_then(|l| l.verified_name.clone());
                    // And only from a device of THIS device's own owner: from
                    // someone else's device (or a plain pairing) an
                    // introduction would add a device nobody here agreed to.
                    let same_owner_hub = hub_record.as_deref().is_some_and(|h| {
                        let records: Vec<Value> = std::fs::read_to_string(ports.store.devices_path())
                            .ok()
                            .and_then(|raw| serde_json::from_str(&raw).ok())
                            .unwrap_or_default();
                        crate::consent::intro_hub_is_same_owner(&records, h, ports.identity.owner_pub_for_resources())
                    });
                    let may_vouch = trusted
                        && same_owner_hub
                        && hub_record
                            .as_deref()
                            .is_some_and(|h| !ports.store.device_was_introduced(h));
                    let stored = if may_vouch && isec.len() == 64 && !iname.is_empty() {
                        match ports
                            .store
                            .devices_store_new(&iname, &isec, hub_record.as_deref())
                        {
                            Ok(stored) => Some(stored),
                            Err(e) => {
                                log.say(&log.paint(
                                    Tone::Warn,
                                    &format!("  ignored pair-intro from {hub}: {e}"),
                                ));
                                None
                            }
                        }
                    } else {
                        if !may_vouch {
                            let why = if trusted && !same_owner_hub {
                                format!("  ignored an introduction from {hub}: it is not one of this device's owner's devices; pair with a code instead")
                            } else {
                                format!("  ignored pair-intro from unverified peer {hub}")
                            };
                            log.say(&log.paint(Tone::Warn, &why));
                        }
                        None
                    };
                    if let Some(iname) = stored {
                        // The vouch passed every authority check and the store
                        // write succeeded: re-authorize exactly this introduced
                        // identity. Other revoked secrets stay revoked.
                        conn.authorize_binding(&isec);
                        devices.push((iname.clone(), isec.clone()));
                        sess.channels.push(host.channel_of(&isec)); // C30
                        sess.touch();
                        sio.emit("subscribe", json!({ "channels": [host.channel_of(&isec)] }))
                            .await
                            .ok();
                        log.say(&format!(
                            "  {} introduced to '{}' by {}, now a known device",
                            log.paint(Tone::Ok, log.glyph_ok()),
                            iname,
                            hub
                        ));
                        // For identity layer, after introduction, generate nonce challenge to learn peer's identity (0x02 path)
                        // Challenge carries ONLY {nonce, receiver_device_pub} per correction A
                        // Receiver_device_pub is our own overlay key (always exists, not cert-or-zeros)
                        #[cfg(feature = "mesh")]
                        if let Ok(own_dpub) = host.overlay_pubkey() {
                            if let Some(t) = conn.transport_of(&pid) {
                                use ring::rand::{SecureRandom, SystemRandom};
                                let rng = SystemRandom::new();
                                let mut nonce = [0u8; 32];
                                let _ = rng.fill(&mut nonce);
                                // Store pending nonce for this peer, single-use, session-scoped, distinct per concurrent session
                                identity_nonces
                                    .insert(iname.clone(), (nonce, Instant::now(), own_dpub));
                                let challenge = json!({
                                    "type": "identity-nonce-challenge",
                                    "nonce": hex::encode(nonce),
                                    "receiver_device_pub": hex::encode(own_dpub)
                                });
                                let _ = t.send_control(&challenge).await;
                            }
                        }
                    }
                }
                #[cfg(feature = "mesh")]
                Some("identity-nonce-challenge") => {
                    // Received challenge as sender: peer wants to learn our identity, we must respond with sealed cert + possession sig
                    // Challenge carries ONLY {nonce, receiver_device_pub} per correction A, no scope/caps/user data
                    let nonce_hex = v["nonce"].as_str().unwrap_or_default();
                    let recv_dpub_hex = v["receiver_device_pub"].as_str().unwrap_or_default();
                    if let (Ok(nonce_bytes), Ok(recv_dpub_bytes)) =
                        (hex::decode(nonce_hex), hex::decode(recv_dpub_hex))
                    {
                        if nonce_bytes.len() == 32 && recv_dpub_bytes.len() == 32 {
                            let mut nonce_arr = [0u8; 32];
                            nonce_arr.copy_from_slice(&nonce_bytes);
                            let mut recv_dpub_arr = [0u8; 32];
                            recv_dpub_arr.copy_from_slice(&recv_dpub_bytes);
                            // Build possession_msg with 0x02 binding_type, binding_value=nonce, scope own, caps_digest own, cert_hash own, sender=own, receiver=challenger's
                            // For minimal, try to get local device cert for this machine
                            if let Some(local_cert) = ports.identity.local_device_cert() {
                                let scope = filament_id::IntroScope::User.to_byte(); // User-scope for introduce, from own token
                                let caps = "transfer";
                                let caps_d = filament_id::caps_digest(caps);
                                let chash = filament_id::cert_hash(&local_cert);
                                let sender_dpub = local_cert.device_pub;
                                // Possession_msg 8-field: tag, type 0x02, nonce, scope, caps_digest, cert_hash, sender, receiver
                                let msg = filament_id::possession_msg(
                                    0x02,
                                    &nonce_arr,
                                    scope,
                                    &caps_d,
                                    &chash,
                                    &sender_dpub,
                                    &recv_dpub_arr,
                                );
                                if let Ok(sig) = host.overlay_sign_possession(&msg) {
                                    // For introduce path, identity-expose goes over DIRECT A-B DTLS data channel (the introduced pair's OWN transport,
                                    // whose DTLS keys the introducer/hub does NOT know). This is E2E encrypted, so unsealed is actually FINE and BETTER than
                                    // sealing with HKDF(fresh_secret) (which introducer CAN open, since it minted fresh_secret). DTLS gives true A-B E2E,
                                    // introducer is BLIND (cannot read cert), which is stronger. No sealing needed for introduce when sent over direct A-B transport.
                                    // For pair path (0x01), we DO seal via signal path with HKDF(K) because signal goes via server.
                                    let _inner = json!({
                                        "cert": local_cert.to_json(),
                                        "possession_sig": hex::encode(sig)
                                    });
                                    if let Some(t) = conn.transport_of(&pid) {
                                        let payload = json!({
                                            "type": "identity-expose",
                                            "v": 2,
                                            "binding_type": 0x02,
                                            "nonce": hex::encode(nonce_arr),
                                            "cert": local_cert.to_json(),
                                            "possession_sig": hex::encode(sig)
                                        });
                                        let _ = t.send_control(&payload).await;
                                    }
                                }
                            }
                        }
                    }
                }
                #[cfg(feature = "mesh")]
                Some("identity-expose") => {
                    // Received sealed or unsealed identity-expose for introduce path (0x02)
                    // For PAKE path we already handle sealed with possession in pair_cmd, this is for introduce path
                    // Verify against held nonce, own scope/caps, cert_hash locally rebuilt, etc.
                    // For minimal, if we have pending nonce for this peer, verify and store
                    // This is the receiver side (we generated nonce, now receiving expose)
                    let nonce_hex = v["nonce"].as_str().unwrap_or_default();
                    if let Ok(nonce_bytes) = hex::decode(nonce_hex) {
                        if nonce_bytes.len() == 32 {
                            let mut nonce_arr = [0u8; 32];
                            nonce_arr.copy_from_slice(&nonce_bytes);
                            // Check held nonce matches and is single-use
                            if let Some((held_nonce, _ts, _held_recv_dpub)) =
                                identity_nonces.get(&pid)
                            {
                                if held_nonce == &nonce_arr {
                                    // Nonce matches, now verify cert and possession sig
                                    if let Some(cert_json) = v.get("cert") {
                                        if let Some(cert) =
                                            identity::DeviceCert::from_json(cert_json)
                                        {
                                            if cert.verify(identity::now_secs()).is_ok() {
                                                // Verify possession sig
                                                if let Some(sig_hex) =
                                                    v.get("possession_sig").and_then(|x| x.as_str())
                                                {
                                                    if let Ok(sig_bytes) = hex::decode(sig_hex) {
                                                        if sig_bytes.len() == 64 {
                                                            let mut sig_arr = [0u8; 64];
                                                            sig_arr.copy_from_slice(&sig_bytes);
                                                            // Recompute possession_msg with held nonce, own scope/caps, etc.
                                                            let scope =
                                                                filament_id::IntroScope::User
                                                                    .to_byte(); // from own token, not echoed
                                                            let caps_d = filament_id::caps_digest(
                                                                "transfer",
                                                            ); // own caps
                                                            let chash =
                                                                filament_id::cert_hash(&cert);
                                                            if let Ok(own_dpub) =
                                                                host.overlay_pubkey()
                                                            {
                                                                let sender_dpub = cert.device_pub;
                                                                let receiver_dpub = own_dpub; // our own device_pub as receiver
                                                                let msg =
                                                                    filament_id::possession_msg(
                                                                        0x02,
                                                                        &nonce_arr,
                                                                        scope,
                                                                        &caps_d,
                                                                        &chash,
                                                                        &sender_dpub,
                                                                        &receiver_dpub,
                                                                    );
                                                                if filament_id::verify_possession_sig(&cert.device_pub, &msg, &sig_arr).is_ok() {
                                                                    // Anti-reflection, narrowed to device_pub (#41). The outer `if let` is kept
                                                                    // only to preserve the if/else-if chain with the enrollment branch below;
                                                                    // the reflection test itself now compares cert.device_pub against own_dpub
                                                                    // (this machine's LOCAL device pubkey, from the enclosing
                                                                    // overlay_pubkey_bytes()), so a same-owner fleet device (different device_pub,
                                                                    // same user key) is admitted instead of refused. This 0x02 path also binds
                                                                    // receiver_dpub in the possession_msg, so device_pub here is defense-in-depth.
                                                                    if host.user_key().is_some() {
                                                                        if cert.device_pub == own_dpub {
                                                                            // self, refuse
                                                                        } else {
                                                                            // Store as provisional, then promote at overlay after check
                                                                            let _ = ports.identity.store_provisional_identity(&format!("peer-{}", pid), &cert);
                                                                            // Store identity on the link for capability authorization
                                                                            if let Some(l) = conn.link_mut(&pid) {
                                                                                l.identity_device_pub = Some(cert.device_pub);
                                                                                l.identity_user_pub = Some(cert.user_pub);
                                                                                l.identity_binding = cap::BindingStrength::Proven;
                                                                                l.identity_state = cap::IdentityState::Resolved;
                                                                                l.identity_cert_expires = Some(cert.expires);
                                                                            }
                                                                            // The peer by name, not its raw signaling id.
                                                                            let who = conn.link(&pid).map(|l| l.label().to_string()).unwrap_or_else(|| pid.to_string());
                                                                            let line = format!("  {} identity verified for peer {}", log.paint(Tone::Ok, log.glyph_ok()), who);
                                                                            // A raw id is an internal: -v only.
                                                                            if who.as_str() == &pid[..] { log.debug(&line) } else { log.say(&line) }
                                                                            // Erase held nonce single-use
                                                                            identity_nonces.remove(&pid);
                    }
                } else if let Some(uk) = host.user_key() {
                    // Enrollment channel: an ephemeral device is trying to enroll.
                    // Recognize peers on enroll_channel(own_owner_pub) and dial them.
                    let ek = ports.identity.enroll_channel(&uk.public_key_bytes());
                    if v["channel"].as_str() == Some(&ek) {
                        let pid = v["id"].as_str().unwrap_or_default().to_string();
                        if !conn.links.contains_key(&pid) && !conn.direct_pending.contains_key(&pid) {
                            log.debug(&format!("enrollment peer appeared on channel, dialing"));
                        }
                        let r = conn.maybe_adopt(&v, true).await;
                        peer_step(daemon, &pid, "enrollment adoption", r, log.as_ref())?;
                    }
                }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Some("file-offer") => {
                    let Some(t) = conn.transport_of(&pid) else {
                        crate::conn::dropped_no_transport(log.as_ref(), &pid, "file-offer");
                        return Ok(Step::NextPass);
                    };
                    // L1-a (shared-room hardened): on the code path, accept bytes
                    // ONLY from the peer whose ephemeral SPAKE2 ceremony confirmed
                    // (the authenticated sender). Anything else, a pre-auth offer, a
                    // decoy / unrelated room peer, or an offer from a DIFFERENT peer
                    // than the one that authenticated, is refused. (Previously this
                    // only gated the single latched peer, so a decoy could slip an
                    // offer past while we were still authenticating; now it cannot.)
                    // If no peer has authenticated yet, the overall watchdog still
                    // fails loudly should the real sender never confirm.
                    if recv_code_path
                        && (!*recv_pake_done || !conn.holds_code_authority(&pid).await)
                    {
                        // A pre-auth offer from a peer we are STILL authenticating
                        // (it has a live ceremony) is buffered, not lost: the offer
                        // and the sender's confirm crossed on the wire. If that peer
                        // wins auth we replay it; if its ceremony is dropped, the
                        // buffered offer dies with it. A confirmed-but-different peer
                        // (a decoy that authenticated nothing) is simply ignored.
                        if !*recv_pake_done && st.recv_cers.contains_key(&pid) {
                            st.recv_pending_offers.insert(
                                pid.clone(),
                                DeferredControl { value: v.clone(), source: event_source },
                            );
                            log.debug(
                                "buffering a pre-auth file-offer until its ceremony confirms",
                            );
                        } else {
                            log.debug(
                                "ignoring file-offer from a peer that has not authenticated via ephemeral PAKE",
                            );
                            // The ceremony's own sid on a link the confirmation
                            // does not cover: that connection was rebuilt.
                            let rebuilt = *recv_pake_done
                                && conn
                                    .code_session
                                    .as_ref()
                                    .is_some_and(|session| session.sid() == pid.as_str());
                            if rebuilt && !*recv_code_rebuilt_said {
                                *recv_code_rebuilt_said = true;
                                log.critical(&log.paint(
                                    Tone::Warn,
                                    "the connection to the sender was rebuilt after the code was confirmed; nothing more is accepted on this code. Ask for a FRESH code.",
                                ));
                            }
                        }
                        return Ok(Step::NextPass);
                    }
                    // Same race, one layer over: this peer's `fleet-hello` has
                    // not landed yet, so its link still reads binding=None and
                    // the gate below would decline a peer that is seconds from
                    // being Proven. Buffer rather than decide. Bounded by the
                    // link: `fleet-hello` either verifies (we replay) or is
                    // rejected and the link is dropped (the entry goes with it),
                    // so a peer cannot park offers here indefinitely.
                    // "Could this link still prove itself?" is the question, and
                    // `fleet_pending` alone answers a NARROWER one: "have we already
                    // classified it?". The offer can arrive before ChannelReady has
                    // run for that pid, so the set is still empty and the gate
                    // decides against a peer that is seconds from being Proven,
                    // declining with "not in auth key caps" against the empty
                    // ceiling an unverified fleet link is born with. Measured as the
                    // dominant failure once the active-slot bug was fixed: 3 of 4
                    // remaining failures were this decline, not a timeout.
                    //
                    // `__fleet_waited` marks an offer that has already served its
                    // grace, so a peer that never proves itself is decided normally
                    // instead of deferred forever.
                    // MEASURED, and the wider condition was WORSE. Broadening this
                    // to "any untrusted fleet-shaped link could still verify" took
                    // sibling sends from 11/15 to 3/15: `fleet_shaped_link` is true
                    // for nearly every such link, so offers whose hello had ALREADY
                    // been handled were parked too, waited out the full grace, and
                    // were then declined anyway. `fleet_pending` is the honest
                    // predicate because it means "a hello is actually coming".
                    let already_waited = v["__fleet_waited"].as_bool() == Some(true);
                    if !already_waited
                        && crate::recv::fleet::identity_pending(
                            &conn,
                            &pid,
                            fleet_pending.contains(&pid),
                            fleet_verified.contains(&pid),
                        )
                    {
                        log.debug(&format!(
                            "deferring file-offer from {pid}: fleet identity still verifying"
                        ));
                        if cfg!(feature = "fleet") {
                            fleet_deferred_offers.push((
                                pid.clone(),
                                DeferredControl { value: v.clone(), source: event_source },
                                Instant::now() + fleet_offer_grace,
                            ));
                        }
                        return Ok(Step::NextPass);
                    }
                    let id = v["id"].as_str().unwrap_or_default().to_string();
                    let sid = v["sid"].as_u64().unwrap_or(0) as u32;
                    // Never trust a remote name: reduce it to a safe single path
                    // component (basename only, no path separators, no control
                    // bytes). See safe_incoming_name.
                    let raw = v["name"].as_str().unwrap_or("file.bin");
                    let name = filament_transfer::safe_incoming_name(raw);
                    let size = v["size"].as_u64().unwrap_or(0);
                    let offer_head = v["head"].as_str().map(|s| s.to_string());
                    // P4 (GAP-5): the sender's whole-file sha256 (absent for an old
                    // peer). Used to verify-on-completion + drive the delivery-ack.
                    let offer_full = v["full"].as_str().map(|s| s.to_string());
                    let is_resume = v["resume"].as_bool().unwrap_or(false);

                    // A retried offer for a file this dispatch already stored is
                    // not a new transfer. The sender retries the SAME `{uid}-{sid}`
                    // id when its delivery-ack was lost across a link rebuild;
                    // accepting it again stored a second copy and doubled the
                    // reported byte total. Re-ack with the stored name instead.
                    // Only an exact name/size/digest match counts: a reused id
                    // for different content falls through to the normal gates.
                    // Clone out and drop the guard here: the ack below awaits,
                    // and a std MutexGuard must not be held across it.
                    let already = ports
                        .env
                        .delivery
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&id).cloned());
                    if let Some(done) = already {
                        let same = done.name == name
                            && done.size == size
                            && match (&done.full, &offer_full) {
                                (Some(a), Some(b)) => a == b,
                                _ => true,
                            };
                        if same {
                            if let Some(t) = conn.transport_of(&pid) {
                                let mut ack = protocol::delivery_ack_msg(&id, sid);
                                ack["stored"] = serde_json::json!(done.stored_name);
                                let _ = t.send_control(&ack).await;
                            }
                            log.say(&log.paint(
                                Tone::Dim,
                                &format!(
                                    "  {name}: already delivered here; re-acked the sender's retry"
                                ),
                            ));
                            return Ok(Step::NextPass);
                        }
                    }
                    // Every byte of this transfer is here and its completion is
                    // running off the loop (the sender asked again, say over a
                    // rebuilt link). Decide this offer once that completion is
                    // answered, not against a partial being verified and
                    // renamed; tell the sender it is not forgotten meanwhile.
                    if let Some(c) = st.completing_id(&id) {
                        c.reoffers.push((
                            pid.clone(),
                            DeferredControl { value: v.clone(), source: event_source },
                        ));
                        let _ = t.send_control(&protocol::pending_msg(&id)).await;
                        log.debug(&format!(
                            "  {name}: offered again while its completion runs; deciding it after"
                        ));
                        return Ok(Step::NextPass);
                    }

                    // A pinned receive refuses unverifiable legacy offers and
                    // content with a different advertised digest before writing
                    // any bytes. For a match, the ordinary completion path still
                    // hashes the received file and checks it against `offer_full`.
                    if let Some(expected) = expect_sha256.as_deref() {
                        if !sha256_matches(expected, offer_full.as_deref()) {
                            let reason = if offer_full.is_some() {
                                "offered file SHA-256 does not match --expect-sha256"
                            } else {
                                "sender did not provide a whole-file SHA-256 required by --expect-sha256"
                            };
                            log.critical(&log.paint(
                                Tone::Err,
                                &format!(
                                    "  refused {name} from {}: {reason}",
                                    conn.link(&pid).map(|l| l.name.as_str()).unwrap_or_default()
                                ),
                            ));
                            note_refusal(
                                &report,
                                daemon,
                                &name,
                                size,
                                "sha256_mismatch",
                                reason,
                                RefusalClass::Denied,
                            );
                            let r = t.send_control(&protocol::decline_msg(&id)).await;
                            peer_step(daemon, &pid, "digest refusal", r, log.as_ref())?;
                            return Ok(Step::NextPass);
                        }
                    }

                    let part_path = dir.join(format!("{name}.part"));
                    let meta_path = dir.join(format!("{name}.part.meta"));
                    // C7: a partial counts only if size matches AND the
                    // content head matches (when both sides have one).
                    let mut offset = 0u64;
                    // P4: the whole-file digest persisted with the partial, so a
                    // resume after a process restart can still verify-on-completion
                    // even if this particular re-offer omits `full`.
                    let mut prior_full: Option<String> = None;
                    // Stdout cannot resume: a same-named partial in the
                    // directory is not this stream's.
                    if !to_stdout && part_path.is_file() {
                        let prior = std::fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
                        match PartMeta::load(&meta_path) {
                            Some(m) if m.size == size && prior <= size => {
                                let head_ok = match (&m.head, &offer_head) {
                                    (Some(a), Some(b)) => a == b,
                                    _ => true, // legacy peer, size-only fallback
                                };
                                if head_ok {
                                    offset = prior;
                                    prior_full = m.full;
                                } else {
                                    // DEBUG, resilience internal (resume mismatch, restart).
                                    log.debug(&format!(
                                        "{name}: same name+size but different content, restarting from 0"
                                    ));
                                }
                            }
                            _ => {}
                        }
                    }

                    // #30 GAP 2 / #161: hold the offer while identity resolution
                    // is pending. Do NOT decide the offer with an un-resolved
                    // sender.
                    //
                    // #30 (authoritative): if a possession-sig challenge is still
                    // in flight and the binding is not yet Proven, do NOT decide
                    // on Inferred now: the identity-expose that flips us to
                    // Proven is a SEPARATE event this single-consumer loop must
                    // be free to process, so blocking inline would deadlock.
                    //
                    // #161 (both modes, typed-code path): the buffered offer is
                    // replayed at PAKE confirm BEFORE DirectReady issues the 0x02
                    // identity challenge, so the first offer always arrives with
                    // identity unresolved. Revocation is mode-independent (the
                    // #158 absolute Deny fires in both modes), so accepting a
                    // legacy-trusted offer with cert_revoked_for(None)=false lets
                    // a revoked device push a transfer before its stored revoked
                    // cert resolves. Hold the offer while identity is unresolved,
                    // bounded by RECV_IDENTITY_HOLD_DEADLINE from first sight.
                    //
                    // Both self-terminate: the pending_proven entry is removed on
                    // Proven OR its 3s deadline; the #161 hold clears at its own
                    // deadline and the offer below is then decided.
                    //
                    // #161 FAIL-CLOSED EXPIRY: if the hold clears with identity
                    // STILL unresolved on the typed-code path, DENY rather than
                    // proceed. Deciding a legacy-trusted offer with
                    // cert_revoked_for(None)=false would admit a device whose
                    // revocation cannot bind - #156 makes unidentified read as
                    // not-revoked by design, and #161's hold was the only thing
                    // standing between them. The operator is present by
                    // construction (they typed the code), so the cost of denial
                    // is a retry at the terminal, not a lost unattended
                    // transfer. A peer whose ceremony cannot resolve within the
                    // hold is either revoked or on a link the ceremony does not
                    // complete on; both must be refused, not admitted.
                    {
                        let (proven, link_ready, identity_state) = conn
                            .link(&pid)
                            .map(|l| {
                                (
                                    l.identity_binding == cap::BindingStrength::Proven,
                                    l.presence == Presence::Ready,
                                    l.identity_state,
                                )
                            })
                            .unwrap_or((false, false, cap::IdentityState::Pending));
                        let challenge_in_flight =
                            st.pending_proven.lock().unwrap().contains_key(&pid);
                        // A consented transfer may not be decided while its
                        // identity is merely Pending. On the code path consent
                        // is the ceremony itself; on a room it is -y/daemon plus
                        // the active peer selection. Explicit anonymous is a
                        // settled fact and skips the hold.
                        let consented_peer = consented_identity_peer(
                            &conn,
                            &pid,
                            recv_code_path,
                            *recv_pake_done,
                            yes,
                            daemon,
                        ).await;
                        let identity_hold = consented_peer
                            && identity_state == cap::IdentityState::Pending;
                        let expired = if identity_hold && link_ready {
                            recv_identity_hold
                                .entry(pid.clone())
                                .or_insert_with(filament_transport::clock::Instant::now)
                                .elapsed()
                                >= RECV_IDENTITY_HOLD_DEADLINE
                        } else {
                            false
                        };
                        let hold = if identity_hold {
                            if !link_ready {
                                // Transport still establishing (the direct-blocked
                                // fallback brings WebRTC up AFTER PAKE, and the
                                // ChannelReady re-issue delivers the challenge when
                                // it does). Hold without starting the clock.
                                true
                            } else {
                                !expired
                            }
                        } else {
                            host.cap_authoritative() && challenge_in_flight && !proven
                        };
                        if hold {
                            if identity_hold {
                                let due = recv_identity_resent
                                    .get(&pid)
                                    .map(|at| at.elapsed() >= Duration::from_millis(500))
                                    .unwrap_or(true);
                                if !identity_nonces.contains_key(&pid) {
                                    // The readiness site may have run before this
                                    // peer became the consented target (a room
                                    // adoption can select it later), so no
                                    // challenge exists yet. Issue one now.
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
                                    recv_identity_resent.insert(pid.clone(), Instant::now());
                                } else if due
                                    && ports
                                        .identity
                                        .resend_identity_challenge(
                                            &t,
                                            &pid,
                                            &identity_nonces,
                                        )
                                        .await
                                {
                                    recv_identity_resent.insert(pid.clone(), Instant::now());
                                }
                            }
                            let rtx = tx.clone();
                            let rpid = pid.clone();
                            let rv = v.clone();
                            let rsource = event_source;
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                let _ = rtx.send(
                                    DeferredControl { value: rv, source: rsource }
                                        .into_event(&rpid),
                                );
                            });
                            return Ok(Step::NextPass);
                        }
                        if identity_hold && expired {
                            // #161 FAIL-CLOSED EXPIRY. The consented path held the
                            // offer while identity was merely Pending. If that
                            // deadline passes without either a certificate
                            // (Resolved) or an explicit identity-unavailable
                            // (ExplicitlyUnavailableAnonymous), there is no
                            // identity fact to decide on. Refuse rather than
                            // reach the policy site in the ordering window.
                            log.say(
                                "the sender's identity did not settle after consent; refusing the transfer, retry the send",
                            );
                            let reason =
                                "the sender's identity could not be established; a fresh code is required";
                            let r = t
                                .send_control(&policy_decline_msg(&id, Some(reason)))
                                .await;
                            peer_step(daemon, &pid, "identity-timeout decline", r, log.as_ref())?;
                            return Ok(Step::NextPass);
                        }
                    }

                    // C14/C22: consent. -y accepts everything; a resume of a
                    // partial we already said yes to auto-accepts; a verified
                    // device auto-accepts; otherwise the question joins the
                    // pending queue and the answer arrives via StdinLine, a
                    // per-process token marks re-enqueued offers so a remote
                    // peer can't forge "already consented".
                    //
                    // A LAN link is deliberately untrusted/un-Proven, but its
                    // local handshake already verified the sender's pair-secret
                    // MAC. For the BASELINE transfer capability every paired
                    // device holds, an exact authenticated DEVICE reservation
                    // that is still the current store's binding is as good as the
                    // legacy trust flag. Nothing is set on the link and no
                    // owner/worker capability is implied; under authoritative
                    // mode the trust floor still refuses it.
                    // The store this offer waited for (held_reads.rs): the
                    // gate below decides on it, under `with_read_snapshot`.
                    let offer_files = conn.store_view().and_then(|v| v.files.clone());
                    let lan_sender = conn.authenticated_lan_peer(&pid);
                    let sender_name = lan_sender
                        .clone()
                        .unwrap_or_else(|| conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default());
                    let link_trusted = conn.link(&pid).map(|l| l.trusted).unwrap_or(false);
                    // Consent only; the trust floor below still sees the real flag.
                    let consent_trusted = link_trusted || lan_sender.is_some();
                    let consented =
                        v["__consent"].as_str() == Some(ports.env.consent_token.as_str());
                    // Legacy (pre-capability) decision, per mode.
                    // A code is consent: the person typed the code this
                    // sender's ceremony was bound to, which is what `receive
                    // --help` promises ("`receive <code>` never asks"). It
                    // asked `accept? [y/N]` anyway at a terminal. Only the
                    // ceremony peer carries that consent, never a bystander.
                    let code_consent = recv_code_path
                        && *recv_pake_done
                        && conn.holds_code_authority(&pid).await;
                    let legacy_ok = offer_has_consent(
                        daemon,
                        yes,
                        consented,
                        consent_trusted,
                        is_resume && offset > 0,
                        code_consent,
                    );
                    // Capability layer evaluated unconditionally (shadow samples the
                    // legacy-allowed population); legacy stands in shadow, cap gates
                    // under TUNLION_CAP_AUTHORITATIVE.
                    let authoritative = match &conn.store_view() {
                        Some(v) => v.cap_authoritative,
                        None => host.cap_authoritative(),
                    };
                    // Fleet transfer scope, enforced by construction and VERIFIED
                    // here (not hardcoded `true`, which asserted a bound nothing
                    // checked). The offered name is basename-only (see ~14095:
                    // `Path::new(raw).file_name()`, "never trust a remote name with
                    // path separators") and lands in the receiver's OWN drop dir
                    // `dir`, which the sender cannot redirect. Assert the landing
                    // path is within `dir` so a future regression in the sanitizer
                    // or in how `dir` is derived TRIPS the gate (fails closed to
                    // grant-only) instead of silently widening scope. NOTE: this is
                    // a LEXICAL check; a symlink planted at the final `.part` create
                    // could still redirect the write; that is closed separately by the
                    // plain-file-only (O_NOFOLLOW/O_EXCL) write hardening tracked as
                    // a fleet-trust follow-up.
                    let landing = dir.join(&name);
                    let landing_in_bounds =
                        filament_transfer::path_bounds::path_within(&dir, &landing);
                    // Fleet auto-mesh: a sibling (certificate-admitted, never
                    // paired) lands a file only with an explicit grant, read
                    // before peer_authz resolves anything (see below).
                    let gate = |conn: &mut Conn| {
                        let sibling =
                            crate::shell_gate::sibling_facts(conn, &pid, cap::CAP_TRANSFER);
                        file_offer_transfer_gate(
                            conn,
                            &pid,
                            &sibling,
                            legacy_ok,
                            link_trusted,
                            authoritative,
                            landing_in_bounds,
                            &sender_name,
                            log.as_ref(),
                        )
                    };
                    let (ok, xfer_deny_reason, xfer_gate) = match &offer_files {
                        Some(files) => crate::recv::store::with_read_snapshot(files, || gate(&mut *conn)),
                        None => gate(&mut *conn),
                    };
                    // Under authoritative, a capability Deny hard-declines
                    // immediately: no prompt, skip the accept path entirely.
                    if let Some(reason) = cap::transfer_gate_decision(&xfer_gate, authoritative) {
                        log.say(&log.paint(
                            Tone::Dim,
                            &format!("  declined {name} from {sender_name} ({reason})",),
                        ));
                        if daemon {
                            host.enqueue_request_if_requestable(&sender_name, "transfer");
                        }
                        note_refusal(
                            &report,
                            daemon,
                            &name,
                            size,
                            "denied",
                            &format!("declined {name} from {sender_name} ({reason})"),
                            RefusalClass::Denied,
                        );
                        let r = t
                            .send_control(&policy_decline_msg(&id, Some(reason.as_str())))
                            .await;
                        peer_step(daemon, &pid, "decline", r, log.as_ref())?;
                        return Ok(Step::NextPass);
                    }
                    if !ok {
                        if !daemon && ports.env.interactive_terminal && xfer_deny_reason.is_none() {
                            st.pending.push_back((
                                pid.clone(),
                                DeferredControl { value: v.clone(), source: event_source },
                            ));
                            // The sender's no-answer timeout must not fire on a
                            // person who is still deciding; tell it so.
                            let _ = t.send_control(&protocol::pending_msg(&id)).await;
                            st.question_open
                                .store(true, std::sync::atomic::Ordering::Relaxed);
                            if st.pending.len() == 1 {
                                // C25: the question is a PERMANENT line first
                                // (nothing can be asked invisibly), with the
                                // sticky as the live answer tail.
                                let q =
                                    offer_question(log.as_ref(), &sender_name, &name, size, *paired);
                                log.say(&q);
                                front_question(conn.present.as_ref(), log.as_ref(), &q, true);
                                st.question_shown = Instant::now();
                            }
                            return Ok(Step::NextPass); // decision arrives later via StdinLine
                        }
                        // #213: surface the REAL gate reason. In shadow mode a
                        // consent denial returns cap_reason None, so xfer_deny_reason
                        // is Some exactly when the gate refused for a real reason
                        // (revocation, ceiling, authoritative) - surface it. The tty
                        // hint is ONLY for the None case: an unanswered consent
                        // prompt on a non-tty, where passing -y genuinely changes the
                        // outcome. Telling a user to pass a flag they already passed,
                        // for a decision no flag can change, is how a green security
                        // property turns unmeasurable.
                        log.say(&log.paint(
                            Tone::Dim,
                            &format!(
                                "  declined {name} from {sender_name} ({})",
                                if daemon {
                                    xfer_deny_reason.as_deref().unwrap_or("unverified peer")
                                } else if let Some(reason) = xfer_deny_reason.as_deref() {
                                    reason
                                } else {
                                    "no tty, use -y to auto-accept"
                                }
                            ),
                        ));
                        match xfer_deny_reason.as_deref() {
                            Some(reason) => note_refusal(
                                &report,
                                daemon,
                                &name,
                                size,
                                "denied",
                                &format!("declined {name} from {sender_name} ({reason})"),
                                RefusalClass::Denied,
                            ),
                            None => note_refusal(
                                &report,
                                daemon,
                                &name,
                                size,
                                "no_tty",
                                &format!(
                                    "declined {name} from {sender_name}: no tty to ask on and no -y"
                                ),
                                RefusalClass::Usage,
                            ),
                        }
                        let r = t
                            .send_control(&policy_decline_msg(&id, xfer_deny_reason.as_deref()))
                            .await;
                        peer_step(daemon, &pid, "decline", r, log.as_ref())?;
                        return Ok(Step::NextPass);
                    }

                    // C23: never run two streams into one .part, a rejoin
                    // can re-offer a file whose first stream is still live;
                    // accepting both corrupted the path and crashed on the
                    // second rename. First stream wins.
                    //
                    // P0 (GAP-1) exception: a STALL repair re-offers the same file
                    // (resume:true) on a FRESH transport while the OLD stream's
                    // by_sid entry may still linger (its data path went dark). If
                    // the existing stream's transport is itself STALLED past the
                    // threshold, the "first stream" is the wedged one, flush it to
                    // its .part and accept the resume on the live link instead of
                    // declining (a decline would mark the SENDER's transfer done
                    // and abort the recovery). A genuinely FLOWING duplicate still
                    // wins as before.
                    let want_part = dir.join(format!("{name}.part"));
                    if !to_stdout {
                        let dup_keys: Vec<(String, u32)> = st
                            .by_sid
                            .iter()
                            .filter(|(_, inc)| inc.part_path == want_part)
                            .map(|(k, _)| k.clone())
                            .collect();
                        if !dup_keys.is_empty() {
                            // Is ANY existing stream for this file still flowing?
                            //
                            // Not when the same sender re-offers with resume:
                            // it only does that once it judged its own stream
                            // dead (a channel that died, a stall), and when it
                            // re-dialed the same signaling id, `transport_of`
                            // here is the FRESH link, idle for milliseconds
                            // because the offer just arrived on it. Read as
                            // "still flowing", the resume was ignored and the
                            // repaired send never moved another byte.
                            let same_sender_resume = resume_replaces_own_stream(
                                is_resume,
                                dup_keys.iter().map(|k| {
                                    let inc = st.by_sid.get(k);
                                    Lingering {
                                        pid: k.0.as_str(),
                                        id: inc.map(|i| i.id.as_str()).unwrap_or_default(),
                                        accepted_on: inc.and_then(|i| i.accepted_on),
                                    }
                                }),
                                &pid,
                                &id,
                                conn.link(&pid).map(|l| l.source),
                            ) || transfer_moved_link(
                                dup_keys.iter().map(|k| {
                                    (
                                        k.0.as_str(),
                                        st.by_sid.get(k).map(|i| i.id.as_str()).unwrap_or_default(),
                                        conn.link(&k.0).and_then(|l| l.verified_name.as_deref()),
                                    )
                                }),
                                &pid,
                                &id,
                                conn.link(&pid).and_then(|l| l.verified_name.as_deref()),
                            );
                            let any_flowing = !same_sender_resume
                                && dup_keys.iter().any(|(p, _)| {
                                    conn.transport_of(p)
                                        .map(|t| t.idle_ms() < net::stall_ms())
                                        .unwrap_or(false)
                                });
                            if any_flowing {
                                // A real concurrent duplicate, first (flowing)
                                // stream wins. Ignore WITHOUT marking the sender
                                // done (a benign skip, not a user decline).
                                log.say(&log.paint(
                                    Tone::Dim,
                                    &format!(
                                        "  (duplicate offer for {name} ignored, already receiving it)"
                                    ),
                                ));
                                return Ok(Step::NextPass);
                            }
                            // The lingering stream(s) are STALLED, flush their
                            // partials to disk and drop them so the resume below
                            // re-opens the .part from its saved offset. The
                            // resume reads the offset the writes left (the
                            // file's length and its meta), not what reached the
                            // platter, so the fsync is for a crash only and runs
                            // on its own task: awaited here it held the loop for
                            // as long as the disk took.
                            for k in dup_keys {
                                if let Some(inc) = st.by_sid.remove(&k) {
                                    st.park(&host, inc);
                                }
                            }
                        }
                    }

                    // `-o -` has no `.part` to key the C23 guard above on, so it
                    // used to skip it: a re-offer of a transfer whose stream was
                    // still open (a path promote mid-transfer, a rebuilt link)
                    // opened a SECOND stdout sink, both wrote, and the reader got
                    // the file plus the first stream's prefix while the second
                    // sink's own digest said "verified". Stdout cannot seek, so a
                    // transfer has exactly one sink: the re-offer continues it
                    // from what it already wrote, or, while that stream is still
                    // flowing, is ignored as the same duplicate a file's is.
                    if to_stdout {
                        let offering_sender = conn.link(&pid).and_then(|l| l.verified_name.clone());
                        let dup_keys = stdout_streams_of_transfer(
                            st.by_sid.iter().filter(|(_, inc)| inc.stdout.is_some()).map(|(k, inc)| {
                                (k, inc.id.as_str(), inc.sender.as_deref())
                            }),
                            &pid,
                            &id,
                            offering_sender.as_deref(),
                        );
                        if !dup_keys.is_empty() {
                            let same_sender_resume = resume_replaces_own_stream(
                                is_resume,
                                dup_keys.iter().map(|k| {
                                    let inc = st.by_sid.get(k);
                                    Lingering {
                                        pid: k.0.as_str(),
                                        id: inc.map(|i| i.id.as_str()).unwrap_or_default(),
                                        accepted_on: inc.and_then(|i| i.accepted_on),
                                    }
                                }),
                                &pid,
                                &id,
                                conn.link(&pid).map(|l| l.source),
                            );
                            let any_flowing = !same_sender_resume
                                && dup_keys.iter().any(|(p, _)| {
                                    conn.transport_of(p)
                                        .map(|t| t.idle_ms() < net::stall_ms())
                                        .unwrap_or(false)
                                });
                            if any_flowing {
                                log.say(&log.paint(
                                    Tone::Dim,
                                    &format!(
                                        "  (duplicate offer for {name} ignored, already receiving it)"
                                    ),
                                ));
                                return Ok(Step::NextPass);
                            }
                            let mut open: Vec<IncomingFile> =
                                dup_keys.iter().filter_map(|k| st.by_sid.remove(k)).collect();
                            // One sink per transfer is what this keeps true, so
                            // there is at most one; any other would be the bug.
                            let inc = open.remove(0);
                            let written = inc
                                .stdout
                                .as_ref()
                                .and_then(|s| s.lock().ok().map(|s| s.written()))
                                .unwrap_or(0);
                            log.debug(&format!(
                                "{name}: re-offered on a new stream, continuing stdout at {}",
                                crate::present::human(written)
                            ));
                            // The old stream's writers keep their own counters:
                            // whatever they still put lands in the same in-order
                            // sink, which skips bytes it already wrote.
                            let full = inc.full.clone().or(offer_full.clone());
                            st.by_sid.insert(
                                (pid.clone(), sid),
                                IncomingFile {
                                    full,
                                    inflight: Arc::new(AtomicI64::new(0)),
                                    end_seen: Arc::new(AtomicBool::new(false)),
                                    completion: Arc::new(crate::recv::CompletionGate::default()),
                                    ack_sid: 0,
                                    sender: offering_sender,
                                    accepted_on: conn.link(&pid).map(|l| l.source),
                                    ..inc
                                },
                            );
                            let mut accept = protocol::accept_msg(&id, written);
                            accept["sequential"] = json!(true);
                            t.send_control(&accept).await?;
                            return Ok(Step::NextPass);
                        }
                    }

                    if to_stdout {
                        // Pipe mode: no part files, no resume, pure stream.
                        // Write through a dup of fd 1 so dropping the writer
                        // never closes the process's real stdout. A dup, not
                        // an open of /dev/stdout: that reopen re-checks the
                        // pipe's permissions and failed with a bare EACCES
                        // under a privilege drop (see `dup_stdout`).
                        // (Windows: -o - is not supported yet; see G-e.)
                        #[cfg(not(unix))]
                        {
                            bail!("-o - (stdout streaming) is not supported on this platform yet");
                        }
                        #[cfg(unix)]
                        {
                            let out = crate::recv::dup_stdout().context(STDOUT_DUP_FAILED)?;
                            let sink_out = out.try_clone().context(STDOUT_DUP_FAILED)?;
                            // A pipe cannot seek, so stdout gets an in-order
                            // writer (StdoutSink) instead of positional writes,
                            // which failed every `-o - | reader` with ESPIPE. It
                            // hashes what it writes, so the stream is verified
                            // against the offered digest and acked like a file.
                            let sink = Arc::new(std::sync::Mutex::new(
                                crate::recv::StdoutSink::sharing(
                                    sink_out,
                                    crate::recv::process_stdout_ledger(),
                                ),
                            ));
                            st.by_sid.insert(
                                (pid.clone(), sid),
                                IncomingFile {
                                    id: id.clone(),
                                    name,
                                    size,
                                    received: Arc::new(AtomicU64::new(0)),
                                    ranges: Arc::new(std::sync::Mutex::new(vec![])),
                                    file: Arc::new(out),
                                    part_path: PathBuf::new(),
                                    full: offer_full.clone(),
                                    inflight: Arc::new(AtomicI64::new(0)),
                                    end_seen: Arc::new(AtomicBool::new(false)),
                                    completion: Arc::new(crate::recv::CompletionGate::default()),
                                    ack_sid: 0,
                                    last_tick: 0,
                                    bar: conn.present.progress("(stdout)", size),
                                    write_err: Arc::new(std::sync::Mutex::new(None)),
                                    stdout: Some(sink),
                                    sender: conn.link(&pid).and_then(|l| l.verified_name.clone()),
                                    accepted_on: conn.link(&pid).map(|l| l.source),
                                },
                            );
                            // Ask for ONE in-order stream: split across parallel
                            // links, the second half would have to be held in
                            // memory until the first had been written. An older
                            // sender ignores this and the sink holds a bounded
                            // amount instead. Stdout cannot resume, so offset 0.
                            let mut accept = protocol::accept_msg(&id, 0);
                            accept["sequential"] = json!(true);
                            t.send_control(&accept).await?;
                            return Ok(Step::NextPass);
                        }
                    }
                    // The inbox may have been deleted while this ran: recreate it,
                    // or refuse with that reason (not "No such file or directory").
                    match crate::recv::files::ensure_inbox(host.as_ref(), &dir) {
                        Ok(true) => log.say(&log.paint(
                            Tone::Warn,
                            &format!("  the inbox {} was missing; recreated it", dir.display()),
                        )),
                        Ok(false) => {}
                        Err(e) => {
                            let (token, msg) = crate::recv::files::inbox_refusal(&dir, &name, &e);
                            log.critical(&log.paint(
                                Tone::Err,
                                &format!("  refused {name} from {sender_name}: {msg}"),
                            ));
                            note_refusal(
                                &report,
                                daemon,
                                &name,
                                size,
                                token,
                                &msg,
                                crate::recv::report::storage_kind(token),
                            );
                            let r = t
                                .send_control(&protocol::refuse_msg(&id, token, &msg))
                                .await;
                            peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                            return Ok(Step::NextPass);
                        }
                    }
                    // Refuse up front what cannot fit. Discovering ENOSPC half way
                    // through used to read as a CORRUPT file ("checksum still wrong
                    // after 3 re-fetches") on this side and "the receiver may have
                    // gotten nothing" on the sender's, when the truth was one line:
                    // the disk is full. Unknown free space (a platform that cannot
                    // say) accepts, and a write that then fails is caught below.
                    let need = size.saturating_sub(offset);
                    if let Some(free) = host.free_space(&dir) {
                        if free < need {
                            let (token, msg) = crate::recv::files::storage_refusal(
                                Some(StorageFailure::NoSpace),
                                &name,
                                "",
                                Some(need),
                                Some(free),
                            );
                            log.critical(&log.paint(
                                Tone::Err,
                                &format!("  refused {name} from {sender_name}: {msg}"),
                            ));
                            note_refusal(
                                &report,
                                daemon,
                                &name,
                                size,
                                token,
                                &msg,
                                crate::recv::report::storage_kind(token),
                            );
                            let r = t
                                .send_control(&protocol::refuse_msg(&id, token, &msg))
                                .await;
                            peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                            return Ok(Step::NextPass);
                        }
                    }
                    // P4: the digest to verify against on completion, the current
                    // offer's, else the one persisted with the partial (resume).
                    let effective_full = offer_full.clone().or(prior_full);
                    // A per-file open failure DECLINES this one file (continue),
                    // matching the other offer-accept declines. It must never unwind
                    // the receive loop: that would kill every other in-flight transfer.
                    let file = if offset > 0 {
                        // DEBUG, resilience internal (receiver resuming from offset).
                        log.debug(&format!(
                            "{name}: resuming at {} ({:.0}%)",
                            crate::present::human(offset),
                            offset as f64 / size.max(1) as f64 * 100.0
                        ));
                        // Open with write mode (not append) so we can seek to any
                        // position for multi-stream out-of-order writes.
                        // safe_resume_part: RESOLVE_BENEATH on Linux, O_NOFOLLOW +
                        // fstat regular-file check on other Unix. NO O_EXCL (resume).
                        match crate::recv::safe_resume_part(&part_path).await {
                            Ok(f) => f,
                            Err(e) => {
                                // Typed refusal, never silence: a decline the sender
                                // never hears about is a sender that waits forever.
                                let (token, msg) = crate::recv::files::storage_refusal(
                                    host.storage_failure(&e),
                                    &name,
                                    &e.to_string(),
                                    None,
                                    None,
                                );
                                log.critical(&log.paint(
                                    Tone::Err,
                                    &format!("  refused {name} from {sender_name}: {msg}"),
                                ));
                                note_refusal(
                                    &report,
                                    daemon,
                                    &name,
                                    size,
                                    token,
                                    &msg,
                                    crate::recv::report::storage_kind(token),
                                );
                                let r = t
                                    .send_control(&protocol::refuse_msg(&id, token, &msg))
                                    .await;
                                peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                                return Ok(Step::NextPass);
                            }
                        }
                    } else {
                        // Restart-from-0: a leftover .part of different content/size
                        // (interrupted transfer, or a common filename from another
                        // peer) must not block the fresh create. safe_create_part uses
                        // O_EXCL to refuse a planted symlink, which EEXISTs on any
                        // leftover .part; that Err used to unwind the whole loop. Remove
                        // the stale partial first (unlinking a symlink drops the link,
                        // not its target); a symlink planted in the gap still trips
                        // O_EXCL and is declined below, not followed.
                        let _ = std::fs::remove_file(&part_path);
                        let created = match (PartMeta {
                            size,
                            head: offer_head,
                            full: effective_full.clone(),
                        }
                        .store(&meta_path))
                        {
                            Ok(()) => crate::recv::safe_create_part(&part_path).await,
                            Err(e) => Err(e),
                        };
                        match created {
                            Ok(f) => f,
                            Err(e) => {
                                // The create failed (disk full, a name the filesystem
                                // refuses, a read-only or unwritable folder). This used
                                // to be a debug line and a silent `continue`, so the
                                // sender re-offered forever. Say why, to both ends.
                                crate::recv::discard_partial(&part_path);
                                let (token, msg) = crate::recv::files::storage_refusal(
                                    host.storage_failure(&e),
                                    &name,
                                    &e.to_string(),
                                    None,
                                    None,
                                );
                                log.critical(&log.paint(
                                    Tone::Err,
                                    &format!("  refused {name} from {sender_name}: {msg}"),
                                ));
                                note_refusal(
                                    &report,
                                    daemon,
                                    &name,
                                    size,
                                    token,
                                    &msg,
                                    crate::recv::report::storage_kind(token),
                                );
                                let r = t
                                    .send_control(&protocol::refuse_msg(&id, token, &msg))
                                    .await;
                                peer_step(daemon, &pid, "refusal", r, log.as_ref())?;
                                return Ok(Step::NextPass);
                            }
                        }
                    };
                    let bar = conn.present.progress(&name, size);
                    crate::recv::transfer_truth::note_part(
                        &mut *session_parts,
                        &name,
                        &part_path,
                        size,
                    );
                    let file = Arc::new(file.into_std().await);
                    let received = Arc::new(AtomicU64::new(offset));
                    let ranges = Arc::new(std::sync::Mutex::new(if offset > 0 {
                        vec![(0, offset)]
                    } else {
                        vec![]
                    }));
                    st.by_sid.insert(
                        (pid.clone(), sid),
                        IncomingFile {
                            id: id.clone(),
                            name,
                            size,
                            received,
                            ranges,
                            file,
                            part_path,
                            full: effective_full,
                            inflight: Arc::new(AtomicI64::new(0)),
                            end_seen: Arc::new(AtomicBool::new(false)),
                            completion: Arc::new(crate::recv::CompletionGate::default()),
                            ack_sid: 0,
                            last_tick: 0,
                            bar,
                            write_err: Arc::new(std::sync::Mutex::new(None)),
                            stdout: None,
                            sender: conn.link(&pid).and_then(|l| l.verified_name.clone()),
                            accepted_on: conn.link(&pid).map(|l| l.source),
                        },
                    );
                    // The accept could not be sent (the link died under us): drop
                    // the stream just registered. Its .part stays for the
                    // sender's resume on the next link.
                    let r = t.send_control(&protocol::accept_msg(&id, offset)).await;
                    if peer_step(daemon, &pid, "accept", r, log.as_ref())?.is_none() {
                        st.by_sid.remove(&(pid.clone(), sid));
                    }
                }
                // The sender stopped streaming this transfer ON THIS LINK and
                // will resume it on another (a warm send that fell back to its
                // own link, `l2::warm_send`). Keep the partial, release the
                // stream: left open, it would make the resume look like a
                // second stream into the same `.part` (C23) and be ignored.
                // Never on a code receive (a warm send is never a code send),
                // and never a `-o -` sink, which continues by transfer id.
                Some("file-park") => {
                    if recv_code_path || to_stdout {
                        return Ok(Step::NextPass);
                    }
                    let id = v["id"].as_str().unwrap_or_default();
                    let keys: Vec<(String, u32)> = st
                        .by_sid
                        .iter()
                        .filter(|((p, _), inc)| *p == pid && inc.id == id)
                        .map(|(k, _)| k.clone())
                        .collect();
                    for key in keys {
                        if let Some(inc) = st.by_sid.remove(&key) {
                            log.debug(&format!(
                                "{}: parked at {} for resume (the sender moved it to another link)",
                                inc.name,
                                crate::present::human(inc.received.load(Ordering::Relaxed))
                            ));
                            st.park(&host, inc);
                        }
                    }
                }
                // The sender could not read its own source part way through: the
                // partial here can never be completed from it, so it is removed,
                // never kept as junk (`unread`, `unread.part`, `unread.part.meta`
                // were left behind before this message existed).
                Some("file-cancel") => {
                    if !admit_code_stream_event(
                        &conn,
                        &mut *code_authority_cache,
                        recv_code_path,
                        *recv_pake_done,
                        &pid,
                        &mut st.by_sid,
                        log.as_ref(),
                        CodeStreamEvent::Cancel,
                    )
                    .await?
                    {
                        return Ok(Step::NextPass);
                    }
                    let id = v["id"].as_str().unwrap_or_default().to_string();
                    let reason: String = v["reason"]
                        .as_str()
                        .unwrap_or("the sender cancelled it")
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(300)
                        .collect();
                    // Every byte already arrived and the completion is running:
                    // its own check decides the file. Removing the partial by
                    // name below would pull it from under the completion.
                    if st.completing_id(&id).is_some() {
                        log.debug(&format!(
                            "  file-cancel for {id} after its last byte ({reason}); its completion decides"
                        ));
                        return Ok(Step::NextPass);
                    }
                    let keys: Vec<(String, u32)> = st
                        .by_sid
                        .iter()
                        .filter(|((p, _), inc)| *p == pid && inc.id == id)
                        .map(|(k, _)| k.clone())
                        .collect();
                    let remove_part = |part: &Path| {
                        let _ = std::fs::remove_file(part);
                        let mut meta = part.as_os_str().to_owned();
                        meta.push(".meta");
                        let _ = std::fs::remove_file(PathBuf::from(meta));
                    };
                    // The stream may already be parked (the sender's leave can
                    // land first and flush it out of the table), so the partial
                    // is also found by the name it was offered under.
                    let mut names: Vec<String> = Vec::new();
                    for k in keys {
                        if let Some(inc) = st.by_sid.remove(&k) {
                            if !to_stdout {
                                remove_part(inc.part_path.as_path());
                            }
                            names.push(inc.name.clone());
                        }
                    }
                    if names.is_empty() && !to_stdout {
                        if let Some(raw) = v["name"].as_str() {
                            let name = filament_transfer::safe_incoming_name(raw);
                            let part = dir.join(format!("{name}.part"));
                            if part.is_file() {
                                remove_part(part.as_path());
                                names.push(name);
                            }
                        }
                    }
                    for name in names {
                        log.critical(&log.paint(
                            Tone::Warn,
                            &format!("  {name}: the sender cancelled it ({reason}); its partial was removed"),
                        ));
                        *sender_cancelled = Some(format!("{name}: {reason}"));
                    }
                }
                Some("file-end") => {
                    // Test hook (gate 18 standalone repro): drop the file-end
                    // control frame so a fully-received stream is stranded in
                    // by_sid, mirrors a sender whose PC tears down before the
                    // best-effort file-end is delivered.
                    if test_hooks::drop_file_end() {
                        return Ok(Step::NextPass);
                    }
                    if !admit_code_stream_event(
                        &conn,
                        &mut *code_authority_cache,
                        recv_code_path,
                        *recv_pake_done,
                        &pid,
                        &mut st.by_sid,
                        log.as_ref(),
                        CodeStreamEvent::FileEnd,
                    )
                    .await?
                    {
                        return Ok(Step::NextPass);
                    }
                    let sid = v["sid"].as_u64().unwrap_or(0) as u32;
                    // Exactly-once completion: the gate records end_seen and
                    // then checks inflight under SeqCst. If a writer drained
                    // the stream between those steps, this side claims the
                    // completion instead of both sides deferring forever.
                    let process_now = {
                        match st.by_sid.get_mut(&(pid.clone(), sid)) {
                            None => false, // unknown stream
                            Some(inc) => {
                                inc.ack_sid = sid;
                                inc.completion.file_end(&inc.inflight, &inc.end_seen)
                            }
                        }
                    };
                    if !process_now {
                        return Ok(Step::NextPass);
                    }
                    // No inflight writes: complete now, off the loop.
                    let Some(inc) = st.by_sid.remove(&(pid.clone(), sid)) else {
                        return Ok(Step::NextPass);
                    };
                    if to_stdout {
                        let sender = inc.sender.clone();
                        let (f, h) = (inc.file.clone(), host.clone());
                        let _ = crate::sim_rt::run_blocking(move || {
                            let _ = h.sync_received_file(&f);
                        })
                        .await;
                        stdout_delivered(&inc, &conn, &pid, sid, &report, &ports.env.delivery).await?;
                        st.completed += 1;
                        conn.note_completed_transfer(&pid, sender.as_deref());
                        return Ok(Step::NextPass);
                    }
                    let from = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                    start_completion(
                        st,
                        &recv_lane,
                        &pid,
                        sid,
                        inc,
                        from,
                        CompletionCtx {
                            dir: &dir,
                            output: &output,
                            daemon,
                            host: &host,
                            log: &log,
                            report: &report,
                            delivery: &ports.env.delivery,
                        },
                    );
                }
                _ => {}
            },
            Ev::MaybeComplete(pid, sid) => {
                // A background writer task finished and was the last inflight,
                // and end_seen was already set. Complete it (verify + delivery
                // ack), off the loop. Continuation is bound to the
                // code-authorized link; a completion with no link finishes
                // bytes already written.
                if !admit_code_stream_event(
                    &conn,
                    &mut *code_authority_cache,
                    recv_code_path,
                    *recv_pake_done,
                    &pid,
                    &mut st.by_sid,
                    log.as_ref(),
                    CodeStreamEvent::Completion,
                )
                .await?
                {
                    return Ok(Step::NextPass);
                }
                if let Some(inc) = st.by_sid.remove(&(pid.clone(), sid)) {
                    if to_stdout {
                        let sender = inc.sender.clone();
                        stdout_delivered(&inc, &conn, &pid, inc.ack_sid, &report, &ports.env.delivery).await?;
                        st.completed += 1;
                        conn.note_completed_transfer(&pid, sender.as_deref());
                        return Ok(Step::NextPass);
                    }
                    let from = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                    start_completion(
                        st,
                        &recv_lane,
                        &pid,
                        sid,
                        inc,
                        from,
                        CompletionCtx {
                            dir: &dir,
                            output: &output,
                            daemon,
                            host: &host,
                            log: &log,
                            report: &report,
                            delivery: &ports.env.delivery,
                        },
                    );
                }
            }
            Ev::Chunk(pid, sid, offset, data) => {
                // Continuation is bound to the code-authorized link.
                if !l2::is_l2_sid(sid)
                    && !admit_code_stream_event(
                        &conn,
                        &mut *code_authority_cache,
                        recv_code_path,
                        *recv_pake_done,
                        &pid,
                        &mut st.by_sid,
                        log.as_ref(),
                        CodeStreamEvent::Chunk,
                    )
                    .await?
                {
                    return Ok(Step::NextPass);
                }
                // L2 streams live in the HIGH half of the sid space, route them
                // to the tunnel mux, never the file-transfer table (the pure
                // high-bit prefix check keeps file send/recv byte-identical).
                // No serving-posture gate here: l2_enabled says whether WE
                // serve L2 opens, but inbound frames also carry replies to
                // streams WE opened (a plain-`up` daemon's warm pty open gets
                // its output dropped as "unknown sid" otherwise, and the
                // verify then misreports a granted session as refused). The
                // mux-map miss below still drops anything truly unknown.
                // A write to this file already failed: stop taking its bytes and
                // tell the sender why, now, instead of letting it stream the rest
                // into a disk that cannot hold it.
                let failed = if l2::is_l2_sid(sid) {
                    None
                } else {
                    st.by_sid
                        .get(&(pid.clone(), sid))
                        .and_then(|inc| inc.write_err.lock().unwrap().clone())
                };
                if let Some(wf) = failed {
                    if let Some(inc) = st.by_sid.remove(&(pid.clone(), sid)) {
                        let from = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                        st.verify_fails.remove(&inc.id);
                        let (fid, token, msg) = refuse_failed_write(
                            inc,
                            &dir,
                            &wf,
                            &from,
                            daemon,
                            &report,
                            log.as_ref(),
                            host.as_ref(),
                        );
                        if let Some(t) = conn.transport_of(&pid) {
                            let _ = t
                                .send_control(&protocol::refuse_msg(&fid, token, &msg))
                                .await;
                        }
                    }
                    return Ok(Step::NextPass);
                }
                if l2::is_l2_sid(sid) {
                    if let Some(mux) = l2_muxes.get(&pid) {
                        mux.on_frame(sid, data).await;
                    }
                } else if let Some(inc) = st.by_sid.get_mut(&(pid.clone(), sid)) {
                    // --- TRACE recv path ---
                    let trace = cfg!(feature = "debug-logs") && ports.env.trace_throughput;
                    let t_recv_start = if trace {
                        Some(filament_transport::clock::Instant::now())
                    } else {
                        None
                    };
                    // Determine the write position: absolute offset from the
                    // sender. Both QUIC and DataChannel now frame the offset.
                    // An offsetless frame is impossible under the new scheme.
                    let pos: u64 = match offset {
                        Some(off) => off,
                        None => {
                            dlog!(
                                "[recv] REFUSING offsetless chunk sid={sid}: transport must frame offset"
                            );
                            return Ok(Step::NextPass);
                        }
                    };
                    // The peer chose both the offset and the length. Nothing it
                    // writes may land past the size it offered (a sparse file of
                    // any size is otherwise one frame away), and the coverage
                    // list must stay bounded (every disjoint chunk adds a range).
                    if !chunk_fits_offer(pos, data.len(), inc.size)
                        || inc.ranges.lock().map(|r| r.len()).unwrap_or(usize::MAX)
                            >= MAX_RECV_RANGES
                    {
                        log.debug(&format!(
                            "  refusing chunk for sid {sid} from {pid}: {} bytes at {pos} is outside the offered {} bytes or too fragmented",
                            data.len(),
                            inc.size
                        ));
                        return Ok(Step::NextPass);
                    }
                    inc.inflight.fetch_add(1, Ordering::SeqCst);
                    let file = Arc::clone(&inc.file);
                    let stdout_sink = inc.stdout.clone();
                    let inflight = Arc::clone(&inc.inflight);
                    let end_seen = Arc::clone(&inc.end_seen);
                    let completion = Arc::clone(&inc.completion);
                    let ranges = Arc::clone(&inc.ranges);
                    let received = Arc::clone(&inc.received);
                    let write_err = Arc::clone(&inc.write_err);
                    let tx = tx.clone();
                    let pid_c = pid.clone();
                    let data_len = data.len();
                    let trace_inner = trace;
                    writer_tasks.spawn(pid.clone(), sid, move || {
                        // Own the inflight count before touching the sink: even
                        // a panic in the write path must decrement it, and, when
                        // this was the last writer, wake the event loop.
                        let _inflight = InflightGuard {
                            inflight,
                            end_seen,
                            completion,
                            tx,
                            write_err: Arc::clone(&write_err),
                            pid: pid_c,
                            sid,
                        };
                        let t_pwrite = if trace_inner {
                            Some(filament_transport::clock::Instant::now())
                        } else {
                            None
                        };
                        // `pwrite_at` reports how many iterations the write took;
                        // more than one means a genuine short write. It used to
                        // print that itself, which put terminal output inside the
                        // byte-writing primitive. The primitive returns the fact
                        // now and the decision to report it lives out here.
                        // `-o -` writes in order instead: stdout may be a pipe.
                        let wrote = match &stdout_sink {
                            Some(sink) => crate::recv::stdout_put(sink, pos, &data),
                            None => filament_transfer::pwrite_at(&file, &data, pos),
                        };
                        if let Err(e) = &wrote {
                            // Write failed: do NOT record coverage (leaves the gap),
                            // and record WHY, once. A full disk or a filesystem gone
                            // read-only fails every later write too, and the event
                            // loop turns this into a typed refusal instead of three
                            // re-fetches and a false "corrupt file" verdict.
                            {
                                let mut slot = write_err.lock().unwrap();
                                if slot.is_none() {
                                    *slot = Some(crate::recv::WriteFailure::from_io(e));
                                }
                            }
                            dlog!("[recv] pwrite_at FAILED at pos={pos} len={data_len}: {e}");
                        } else {
                            if let Ok(iters) = &wrote {
                                if *iters > 1 {
                                    dlog!(
                                        "[recv] short write: {iters} iterations for {data_len} bytes at {pos}"
                                    );
                                }
                            }
                            // Write succeeded: record coverage AFTER bytes landed.
                            let mut r = ranges.lock().unwrap();
                            let (_delta, total) = filament_transfer::record_range(&mut *r, pos, data_len);
                            drop(r);
                            // fetch_max, not store: writer tasks run concurrently, so
                            // a task that locked earlier (lower union total) can reach
                            // this line AFTER one that locked later (higher total). The
                            // union total is monotonic, so max() keeps `received` from
                            // regressing to a stale value (which would spuriously trip
                            // the `recvd < size` gate in verify_incoming). Serialized in
                            // the old event-loop path; this race is new to the writer.
                            received.fetch_max(total, Ordering::Relaxed);
                        }
                        let pwrite_us = t_pwrite.map(|t| t.elapsed().as_micros()).unwrap_or(0);
                        if trace_inner && pwrite_us > 1000 {
                            dlog!(
                                "[TRACE recv spawn_blocking] pos={} len={} pwrite={}us",
                                pos,
                                data_len,
                                pwrite_us
                            );
                        }
                    });
                    let recv_us = t_recv_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
                    if trace && recv_us > 500 {
                        dlog!(
                            "[TRACE recv Ev::Chunk] sid={} offset={:?} len={} dispatch={}us",
                            sid,
                            offset,
                            data_len,
                            recv_us
                        );
                    }
                    let r = inc.received.load(Ordering::Relaxed);
                    if r != inc.last_tick {
                        inc.bar.tick(r);
                        inc.last_tick = r;
                    }
                } else {
                    // Chunk arrived for unknown (pid, sid) - log instead of silently dropping.
                    // This happens during transport supersede or stall repair when old chunks
                    // arrive after the by_sid entry was removed.
                    log.debug(&format!(
                        "  dropping chunk for unknown sid {sid} from {pid} ({} bytes)",
                        data.len()
                    ));
                }
            }
            Ev::StdinLine(line) => {
                let ans = line.to_lowercase();
                if !st.pending.is_empty() {
                    // C22/C25: an open question owns stdin, but ONLY explicit
                    // answers count. An empty line (stray CR, idle Enter) used
                    // to default-decline an offer the user never saw; and any
                    // keypress within 300ms of the question appearing is a
                    // buffered stroke, not a decision.
                    if st.question_shown.elapsed() < Duration::from_millis(300) {
                        return Ok(Step::NextPass);
                    }
                    let mut answered = false;
                    if ans == "y" || ans == "yes" {
                        answered = true;
                        let (qpid, mut qv) = st.pending.pop_front().unwrap();
                        conn.present.clear_sticky();
                        qv.value["__consent"] = json!(ports.env.consent_token.clone());
                        let _ = tx.send(qv.into_event(&qpid)); // re-enter the offer path, consented
                    } else if ans == "n" || ans == "no" {
                        answered = true;
                        let (qpid, qv) = st.pending.pop_front().unwrap();
                        conn.present.clear_sticky();
                        let qname = filament_transfer::safe_incoming_name(
                            qv.value["name"].as_str().unwrap_or("file"),
                        );
                        note_refusal(
                            &report,
                            daemon,
                            &qname,
                            qv.value["size"].as_u64().unwrap_or(0),
                            "declined",
                            &format!("declined {qname}"),
                            RefusalClass::Denied,
                        );
                        log.say(&log.paint(
                            Tone::Dim,
                            &format!(
                                "  declined {}",
                                filament_transfer::safe_incoming_name(
                                    qv.value["name"].as_str().unwrap_or("file")
                                )
                            ),
                        ));
                        if let Some(t) = conn.transport_of(&qpid) {
                            let r = t
                                .send_control(&protocol::decline_msg(
                                    qv.value["id"].as_str().unwrap_or_default(),
                                ))
                                .await;
                            peer_step(daemon, &qpid, "decline", r, log.as_ref())?;
                        }
                    }
                    // show the next queued question (or re-show on gibberish)
                    if let Some((qpid, qv)) = st.pending.front() {
                        let s = conn.link(qpid).map(|l| l.name.clone()).unwrap_or_default();
                        let q = offer_question(
                            log.as_ref(),
                            &s,
                            qv.value["name"].as_str().unwrap_or("file"),
                            qv.value["size"].as_u64().unwrap_or(0),
                            *paired,
                        );
                        if answered {
                            log.say(&q); // a NEW question fronted, permanent line (C25)
                            st.question_shown = Instant::now();
                        }
                        front_question(conn.present.as_ref(), log.as_ref(), &q, answered);
                    } else {
                        st.question_open
                            .store(false, std::sync::atomic::Ordering::Relaxed);
                    }
                } else if ans == "devices" {
                    // C29: session commands, `up` is a place you live in.
                    if devices.is_empty() {
                        log.say(&log.paint(
                            Tone::Dim,
                            "  no known devices yet, type a code or `pair` to add one",
                        ));
                    }
                    for (n, s) in devices.iter() {
                        log.say(&format!(
                            "  {}  {}",
                            log.paint(Tone::Bold, n),
                            log.paint(
                                Tone::Dim,
                                &format!("(channel {})", &host.channel_of(s)[..12])
                            )
                        ));
                    }
                } else if let Some(n) = ans.strip_prefix("forget ") {
                    let n = n.trim();
                    if devices.iter().any(|(dn, _)| dn == n) {
                        // A typed command that fails is answered, never a
                        // reason to stop serving everyone else.
                        match ports.store.devices_remove(n) {
                            Ok(()) => {
                                devices.retain(|(dn, _)| dn != n);
                                log.say(&format!(
                                    "  {} forgot '{n}', it can no longer find this machine",
                                    log.paint(Tone::Ok, log.glyph_ok())
                                ));
                            }
                            Err(e) if daemon => log.say(&format!(
                                "  {} could not forget '{n}': {e:#}; still listening",
                                log.paint(Tone::Err, log.glyph_err())
                            )),
                            Err(e) => return Err(e),
                        }
                    } else {
                        log.say(&log.paint(
                            Tone::Dim,
                            &format!("  no device named '{n}' (try `devices`)"),
                        ));
                    }
                } else if daemon && (ans == "pair" || ans == "code" || regex_lite_code(&line)) {
                    // The console no longer pairs in-session: that ceremony
                    // was a v1 code plus a pair secret over a DataChannel the
                    // signaling server could MITM. `tunlion add` / `tunlion join` run the
                    // SPAKE2 ceremony, and the running daemon picks the new
                    // device up from the store.
                    log.say(&log.paint(
                        Tone::Dim,
                        "  to pair a device, run `tunlion add <device>` in another terminal (the other side runs `tunlion join <code>`)",
                    ));
                } else if ans == "pair" || ans == "code" {
                    sio.emit("pair-create", json!({})).await.ok();
                } else if regex_lite_code(&line) {
                    if *claim_in_flight {
                        log.say(&log.paint(
                            Tone::Dim,
                            "  (a claim is already in flight, wait for it to resolve)",
                        ));
                    } else {
                        log.say(&format!("  claiming {}...", log.paint(Tone::Brand, &line)));
                        *paired = true;
                        *claim_in_flight = true;
                        // Same race #599 fixed for the `join` claimer: assert
                        // no room we are about to leave. A cadence `sync`
                        // naming the listening room, handled after the join of
                        // the matched room, would move us back out.
                        *claim_held_room = sess.release_room_for_claim();
                        sio.emit("pair-claim", json!({ "code": line.to_lowercase() }))
                            .await
                            .ok();
                    }
                } else if !line.is_empty() {
                    log.say(&log.paint(
                        Tone::Dim,
                        "  (type a code like brave-otter-123 to claim it · `pair` · `devices` · `forget <name>`)",
                    ));
                }
            }
            Ev::Interrupted => {
                stop.cancel();
                // Let the supervisor drop this future, then run the SAME
                // cleanup epilogue as ordinary return and setup failure.
                return std::future::pending().await;
            }
            // P0 (GAP-1): the inbound transfer stalled (zero bytes, link alive).
            // The receiver participates in the SYMMETRIC direct-QUIC repair: it
            // re-arms its own direct dial so the fresh authenticated connection
            // can form. The `.part` stays on disk; the sender re-offers
            // resume:true on the new transport, so the file continues from its
            // saved offset (no restart-from-zero). For a WebRTC link the repair
            // is the impolite-side ICE-restart inside correct_stall.
            Ev::TransferStalled(pid, idle_ms) => {
                // DEBUG, resilience internal (inbound stall detection).
                log.debug(&log.paint(
                    Tone::Warn,
                    &format!("  inbound stall: {idle_ms}ms with no data from peer, repairing link"),
                ));
                // P0 partial-preservation: flush THIS peer's in-flight partials
                // to their `.part` on disk and release the in-memory handles, so
                // the C23 "already receiving" guard doesn't reject the sender's
                // resume-offer on the FRESH repair link. The `.part` + `.meta`
                // stay on disk; the resume re-opens them from the saved offset
                // (no restart-from-zero). Only this peer's streams are dropped,
                // other links keep flowing.
                let stale: Vec<(String, u32)> = st
                    .by_sid
                    .keys()
                    .filter(|(p, _)| *p == pid)
                    .cloned()
                    .collect();
                for key in stale {
                    if let Some(inc) = st.by_sid.remove(&key) {
                        log.debug(&format!(
                            "{}: parked at {} for resume",
                            inc.name,
                            crate::present::human(inc.received.load(Ordering::Relaxed))
                        ));
                        st.park(&host, inc);
                    }
                }
                match conn.correct_stall(&pid).await {
                    // Receiver has nothing to re-offer; the sender owns the offer.
                    // Rung (a) is a no-op here, wait for the sender's re-offer.
                    Rung::Resume => {}
                    Rung::Repaired => {}
                    // Rung (d) P1: the receiver re-established over the TURN relay
                    // (relay-only ICE), preserving its `.part`. The sender re-offers
                    // resume:true on the fresh relay link, the file continues from
                    // its saved offset. Nothing to do here.
                    Rung::Relayed => {}
                    // Direct rungs spent AND relay forbidden / already on relay:
                    // failed CLEANLY, partial kept on disk (message already shown).
                    Rung::Exhausted => {}
                }
            }
            // Losing the sender is only an ERROR when nothing completed,
            // after a successful transfer it's just closure (the quiet-exit
            // prints the same `done (N files).` the peer-left path would).
            Ev::Stuck(pid, generation) => {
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
            }
            // RetryLink: the stuck-link ladder's scheduled retry came due (the
            // backoff runs on a timer task, never on this loop). Its exhausted
            // outcome is the same as a lost link's, so it shares the handling.
            ev @ (Ev::GraceExpired(..) | Ev::RetryLink(..)) => {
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
            }
            Ev::PcState(pid, s) => {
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
            Ev::PeerLeft(v) => {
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
            }
            _ => {}
        }
        drop(store_scope);
        Ok(Step::Proceed)
    }
}
