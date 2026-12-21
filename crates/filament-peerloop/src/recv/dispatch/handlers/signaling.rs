//! Signaling-server events: presence, pairing, the roster, relayed signals.

use super::*;

impl RecvLoop<'_> {
    /// `Ev::KnownPeerLeft(v)`.
    pub(in crate::recv::dispatch) fn on_known_peer_left(
        &mut self,
        v: Value,
    ) {
        let RecvLoop {
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        conn.on_known_peer_left(&v);
    }

    /// `Ev::PairMatched(v)`.
    pub(in crate::recv::dispatch) async fn on_pair_matched(
        &mut self,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref mut ports,
            ref mut sio,
            ref mut sess,
            run: RunArgs {
                ref my_uid,
                ..
            },
            claim: CodeClaim {
                ref mut claim_in_flight,
                ref mut claim_held_room,
                ..
            },
            ..
        } = *self;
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

    /// `Ev::Synced(v)`.
    pub(in crate::recv::dispatch) async fn on_synced_with_read(
        &mut self,
        v: Value,
    ) -> Result<()> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut devices,
            run: RunArgs {
                daemon,
                ..
            },
            reads: StoreReads {
                ref authkey_channels,
                ref mesh_root_channel,
                ref mesh_backoff,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let channel_peers = v[held_reads::DIGEST_ADOPT].as_array().cloned().unwrap_or_default();
        for p in &channel_peers {
            if host.is_self_uid(&conn.my_uid, p["uid"].as_str()) {
                continue;
            }
            // #892: a sid the retry ladder gave up on is not re-adopted
            // because the server's digest still lists it, for its retirement
            // window only (`Conn::sid_retired`: 2 minutes, doubling per
            // re-retirement to 30). After it, this channel-digest recovery runs
            // as before and is what re-links a device whose transport broke
            // both ways while its signaling session held (CONTRACT.md I-GAP).
            if conn.sid_retired(p["id"].as_str().unwrap_or_default()) {
                continue;
            }
            if let Some((name, secret)) = devices.iter().find(|(_, s)| {
                host.channel_of(s) == p["channel"].as_str().unwrap_or_default()
            }) {
                let pid = p["id"].as_str().unwrap_or_default().to_string();
                let (name, secret) = (name.clone(), secret.clone());
                conn.file_roster_entry(p);
                conn.start_direct(&pid, &secret).await;
                // Channel-digest recovery stays outside the room give-up
                // suppression (`match_adoption_source`); only the bounded
                // retirement window above holds it back.
                let r = conn.maybe_adopt(p, true).await;
                peer_step(daemon, &pid, "channel-digest adoption", r, log.as_ref())?;
                if let Some(l) = conn.link_mut(&pid) {
                    l.expected_secret = Some((name, secret));
                }
            } else if p["channel"].as_str().is_some_and(|ch| {
                authkey_channels.contains(ch) || mesh_root_channel.as_deref() == Some(ch)
            }) {
                if crate::recv::dispatch::mesh_backoff_active(mesh_backoff, p["uid"].as_str(), Instant::now()) {
                    continue;
                }
                let pid = p["id"].as_str().unwrap_or_default().to_string();
                conn.file_roster_entry(p);
                let r = conn.maybe_adopt(p, true).await;
                peer_step(daemon, &pid, "access channel digest adoption", r, log.as_ref())?;
            } else if let Some(pub_bytes) = host.owner_pub() {
                let enroll_channel =
                    ports.identity.enroll_channel(&pub_bytes);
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
        Ok(())
    }

    /// `Ev::Synced(v)`.
    pub(in crate::recv::dispatch) async fn on_synced(
        &mut self,
        v: Value,
    ) -> Result<()> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut sess,
            ref mut devices,
            ref sync_tasks,
            run: RunArgs {
                daemon,
                ..
            },
            fleet: FleetLinks {
                ref mut fleet_pending,
                ref mut fleet_verified,
                ..
            },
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
            ticks: Ticks {
                ref mut digest_epoch_fresh,
                ref mut digest_alone,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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
            // Rig hook: keep digest-absent links, as a stuck link that still
            // counts as live keeps them in the field, so the stuck-link ladder
            // is what ends them.
            if crate::test_hooks::keep_digest_absent_links() {
                for pid in channel_gone.drain(..) {
                    log.debug(&format!("tunlion: digest-absent link kept (test hook) peer={pid}"));
                }
            }
            for pid in channel_gone {
                let name = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                // Drop first: its close releases a sync task parked in a write.
                conn.retire_link(&pid, crate::conn::DropReason::PeerGone);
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
            // Rig hook: keep digest-absent links, as a stuck link that still
            // counts as live keeps them in the field, so the stuck-link ladder
            // is what ends them.
            if crate::test_hooks::keep_digest_absent_links() {
                for pid in gone.drain(..) {
                    log.debug(&format!("tunlion: digest-absent link kept (test hook) peer={pid}"));
                }
            }
            for pid in gone {
                let name = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
                // Drop first: its close releases a sync task parked in a write.
                conn.retire_link(&pid, crate::conn::DropReason::PeerGone);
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
        Ok(())
    }

    /// `Ev::PairCode(v)`.
    pub(in crate::recv::dispatch) fn on_pair_code(
        &mut self,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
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

    /// `Ev::PairUsed(_)`.
    pub(in crate::recv::dispatch) fn on_pair_used(&mut self) {
        let RecvLoop {
            ref log,
            ..
        } = *self;
        log.say(&log.paint(Tone::Dim, "  code claimed, connecting..."));
    }

    /// `Ev::PairError(v)`.
    pub(in crate::recv::dispatch) fn on_pair_error(
        &mut self,
        v: Value,
    ) -> Result<()> {
        let RecvLoop {
            ref log,
            ref mut conn,
            ref mut st,
            ref mut sess,
            run: RunArgs {
                ref code,
                ..
            },
            claim: CodeClaim {
                ref mut paired,
                ref mut claim_in_flight,
                ref mut claim_held_room,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        let hint = filament_pair::pair_words::pair_error_sentence(
            v["error"].as_str().unwrap_or("?"),
            v["why"].as_str().unwrap_or_default(),
        );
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
        Ok(())
    }

    /// `Ev::Welcome(v)`.
    pub(in crate::recv::dispatch) async fn on_welcome(
        &mut self,
        v: Value,
    ) -> Result<()> {
        let RecvLoop {
            ref log,
            ref mut conn,
            ref mut sess,
            run: RunArgs {
                daemon,
                ..
            },
            ticks: Ticks {
                ref mut digest_epoch_fresh,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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
        Ok(())
    }

    /// `Ev::KnownPeer(v)`.
    pub(in crate::recv::dispatch) async fn on_known_peer(
        &mut self,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut sio,
            ref mut devices,
            run: RunArgs {
                daemon,
                ..
            },
            claim: CodeClaim {
                code_only,
                ..
            },
            fleet: FleetLinks {
                ref mut fleet_pending,
                ref mut fleet_arm_at,
                ref mut fleet_verified,
                ref mut brokered,
                ref mut brokered_pids,
                ..
            },
            revoke: Revocation {
                ref mut revocation_sweep_now,
                ref mut revoked_secrets,
                ref mut forgotten_channels,
                ..
            },
            mesh: MeshState {
                ref l3,
                ..
            },
            reads: StoreReads {
                ref authkey_channels,
                ref mesh_root_channel,
                ref mesh_backoff,
                ..
            },
            ticks: Ticks {
                ref mut last_warm_hold_tick,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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
        // #892: the server re-pushes `known-peer` on every (re)subscribe and
        // sync tick. That is not the sid making contact, so a sid whose retry
        // ladder was exhausted stays retired here: re-adopting it (this path
        // used to call `maybe_adopt`, a Contact, which lifted the retirement)
        // restarted a fresh five-attempt ladder ~8 s after each exhaustion,
        // 32 times in an hour, for a sid that never answered. The device
        // returning on a new sid is not affected.
        if let Some(pid) = v["id"].as_str().filter(|p| conn.sid_retired(p)) {
            log.trace(&format!("known-peer {pid} re-announced; its retry ladder was exhausted, not re-adopting"));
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
            // WARM-HOLD: a known peer just came online. Adopt it
            // into the auto tier NOW (don't wait up to 10s for the tick) and clear
            // any dormancy/backoff so the reconnect loop owns it from t=0. The
            // start_direct/maybe_adopt below already dial immediately; this makes
            // warm-hold RETRY if that first dial fails or the link later drops.
            // Do NOT add to recent-LRU (that's for ACTUAL use only).
            conn.warm_hold.auto.insert(n.clone());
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
            conn.file_roster_entry(&v);
            // The server re-pushes the roster on every (re)subscribe and sync
            // tick. For a link that is already live, bound to this secret, and
            // past any slot decision, that push changes nothing: adopting it
            // again was 4 to 14 duplicate ADOPT records per push for one peer.
            if !conn.roster_push_changes_nothing(&pid, &n, &sec, v["uid"].as_str()) {
                conn.start_direct(&pid, &sec).await;
                let r = conn.maybe_adopt(&v, true).await;
                peer_step(daemon, &pid, "known-device adoption", r, log.as_ref())?;
            }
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
            conn.start_direct(&pid, &sec).await;
            let r = conn.maybe_adopt(&v, true).await;
            peer_step(daemon, &pid, "brokered adoption", r, log.as_ref())?;
            if let Some(l) = conn.link_mut(&pid) {
                l.expected_secret = Some((name, sec));
                if l.transport.is_some() {
                    crate::recv::revocation::bind_brokered_link(l, &broker);
                }
            }
        } else if ports.identity.is_fleet_channel(v["channel"].as_str().unwrap_or("")) {
            let pid = v["id"].as_str().unwrap_or_default().to_string();
            if !fleet_presence_allowed(true, conn.peer_is_cut_with(&pid, Some(&v))) {
                conn.file_roster_entry(&v);
                log.debug(&format!(
                    "fleet presence for {pid} ignored: frozen or removed in access store"
                ));
            } else {
                // Fleet auto-mesh: a device is present on our fleet meeting
                // point. We hold NO pair secret for it, so this is the
                // secretless presence path (same shape as the enrollment
                // channel below): dial now, prove identity with the
                // certificate once the link is up. Until `fleet-hello`
                // verifies, the link is in `fleet_pending` and authorizes
                // nothing.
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
                            conn.file_roster_entry(&v);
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
            }
        } else if v["channel"].as_str().is_some_and(|ch| {
            authkey_channels.contains(ch) || mesh_root_channel.as_deref() == Some(ch)
        }) {
            if crate::recv::dispatch::mesh_backoff_active(mesh_backoff, v["uid"].as_str(), Instant::now()) {
                return Ok(Step::NextPass);
            }
            let pid = v["id"].as_str().unwrap_or_default().to_string();
            let r = conn.maybe_adopt(&v, true).await;
            peer_step(daemon, &pid, "access channel adoption", r, log.as_ref())?;
        } else if let Some(pub_bytes) = host.owner_pub() {
            // Enrollment channel: an ephemeral device appeared on
            // enroll_channel(own_owner_pub). Dial it (channel-presence
            // path, no room-join) so the auth-key handshake can run.
            let ek = ports.identity.enroll_channel(&pub_bytes);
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
        Ok(Step::Proceed)
    }

    /// `Ev::PeerJoined(v)`.
    pub(in crate::recv::dispatch) async fn on_peer_joined(
        &mut self,
        v: Value,
    ) -> Result<()> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut conn,
            ref mut st,
            run: RunArgs {
                daemon,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        let had_partials = !st.by_sid.is_empty();
        let r = conn.maybe_adopt(&v, true).await;
        let pid = v["id"].as_str().unwrap_or_default();
        let now_active = peer_step(daemon, pid, "peer-joined adoption", r, log.as_ref())?;
        if now_active.unwrap_or(false) && had_partials {
            // Stale per-link sid routing dies with the old link; the
            // .part files live on and the sender's resume re-offers.
            st.park_all(&host);
        }
        Ok(())
    }

    /// `Ev::Signal(v)`.
    pub(in crate::recv::dispatch) async fn on_signal(
        &mut self,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref mut sio,
            ref tx,
            run: RunArgs {
                daemon,
                ..
            },
            claim: CodeClaim {
                recv_code_path,
                ref recv_pake_template,
                ref mut identity_nonces,
                ref mut recv_pending_direct,
                ref mut recv_pake_done,
                recv_pake_budget,
                ref mut recv_pake_overall_deadline,
                ref mut recv_pake_heard,
                ref mut recv_old_peer,
                ..
            },
            fleet: FleetLinks {
                ref mut fleet_pending,
                ref mut fleet_arm_at,
                ref mut fleet_arm_owed,
                ..
            },
            revoke: Revocation {
                ref mut revoked_secrets,
                ref mut forgotten_channels,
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
        if conn.stage_signal(&v) { return Ok(Step::NextPass); }
        let from = v["from"].as_str().unwrap_or_default().to_string();
        // A signal FROM a sid is that sid making contact (the envelope's
        // `from` is server-stamped): a retired sid is adoptable again.
        conn.note_sid_signal(&from, &v["data"]);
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
                let relay_only = data["relay_only"].as_bool() == Some(true);
                conn.answer_upgrade_probe(&from, ports.identity.fleet_rv().as_deref(), relay_only).await;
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
            let peer_is_cut = conn.peer_is_cut(&from);
            if peer_is_cut {
                log.debug(&format!(
                    "transport-offer from {from} ignored: frozen or removed in access store"
                ));
                return Ok(Step::NextPass);
            }
            // Rig hook: hold a dialer's transport-offer for the stuck ladder
            // instead of arming direct for it, the shape where the answering
            // end's link sits next to a peer that dials only direct.
            if crate::test_hooks::hold_transport_offers() && !conn.direct_pending.contains_key(&from) {
                conn.buffer_offer(
                    &from,
                    (cands, srflx, peer_server_public, peer_proto, data["ch"].as_str().map(String::from)),
                );
                log.debug(&format!("buffering transport-offer from {from} (test hook)"));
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
                // The link's own key finds the pairing, not the name it shows.
                // A link that is gone (a one-sided loss dropped it) names
                // no key, so the offer's meeting place (`ch`, else the
                // sender's roster channel) names the device, and an offer
                // for a device warm-hold holds is answered now, not at the
                // next warm-hold tick (`redial_offer_binding`).
                let meeting = data["ch"]
                    .as_str()
                    .or_else(|| conn.roster.get(&from).and_then(|v| v["channel"].as_str()))
                    .map(String::from);
                let known = redial_offer_binding(
                    conn.links
                        .get(&from)
                        .and_then(crate::access_gate::peer_device_key)
                        .and_then(|k| host.pairing_for_key(&k))
                        .map(|p| (p.label, p.secret)),
                    meeting.and_then(|ch| {
                        conn.store_devices().into_iter().find(|(_, s)| host.channel_of(s) == ch)
                    }),
                    // A daemon keeps every online paired device warm (the
                    // auto tier), and an offer on the device's own pair
                    // channel is that device online: the tier itself can
                    // lag, as it is synced from roster presence, which a
                    // dropped link's peer may not have re-sent yet.
                    |name| daemon || conn.warm_hold.should_connect(name),
                );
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
                        log.debug(&format!(
                            "answering re-dial transport-offer from {from} at once ('{name}')"
                        ));
                        conn.start_direct(&from, &secret).await;
                        rearm_armed_nothing = !conn.direct_pending.contains_key(&from);
                    } else {
                        log.debug(&format!(
                            "fleet: re-arm for {from} skipped, armed recently"
                        ));
                        // Owed, not dropped: the offer is buffered below and
                        // nothing else would arm for it once the cooldown
                        // ends (link_manager_model R3).
                        if !conn.direct_pending.contains_key(&from) {
                            fleet_arm_owed.insert(from.clone(), OwedArm::Pair { name: name.clone(), secret: secret.clone() });
                        }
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
                        if fleet_arm_blocked_by_pair_link(&conn, &from, &host.secret_holders()) {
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
                        let pairings = host.pairings();
                        let links: Vec<(String, Option<String>, bool, Option<String>)> = conn
                            .links
                            .iter()
                            .map(|(sid, l)| {
                                (
                                    sid.clone(),
                                    l.uid.clone(),
                                    l.trusted,
                                    l.expected_secret.as_ref().map(|(_, s)| s.clone()),
                                )
                            })
                            .collect();
                        let same_device_fleet_link = crate::recv::fleet::fleet_link_on_same_device(
                            &links,
                            &from,
                            conn.roster.get(&from).and_then(|v| v["uid"].as_str()),
                            &pairings,
                        );
                        let action = linked_fleet_offer_action(
                            conn.links.contains_key(&from),
                            conn.direct_pending.contains_key(&from),
                            data["ch"].as_str(),
                            Some(fleet_ch.as_str()),
                            crate::recv::fleet::shaped_link(&conn, &from, &pairings),
                            fleet_pending.contains(&from),
                            same_device_fleet_link,
                            peer_is_cut,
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
                            // An upgrade probe's offers (`probe: true`) are
                            // answered on a clock of their own: the probe lives
                            // for a few seconds and comes once per steady
                            // interval, so an arm spent by the restart or
                            // presence arm moments before would leave the
                            // answer 30 s late, always after the probe's own
                            // budget (#892 gate F4-F6). Each clock is still one
                            // arm per window, so the retirement drain stays
                            // bounded.
                            let arm_key = if data["probe"].as_bool() == Some(true) {
                                format!("{from}#probe")
                            } else {
                                from.clone()
                            };
                            if fleet_arm_blocked_by_pair_link(&conn, &from, &host.secret_holders()) {
                                log.debug(&format!(
                                    "fleet: arm for {from} skipped, it is a live pair link"
                                ));
                            } else if fleet_arm_allowed(
                                fleet_arm_at.get(&arm_key).copied(),
                                now,
                                FLEET_ARM_COOLDOWN,
                            ) {
                                fleet_arm_at.insert(arm_key, now);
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
                                if !conn.direct_pending.contains_key(&from) {
                                    fleet_arm_owed
                                        .entry(from.clone())
                                        .or_insert_with(|| OwedArm::Fleet { rv: rv.clone() });
                                }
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
                Some("pake-msg") | Some("pake-confirm") | Some("pake-refused")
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
                        // Tell the other side the code did not match, so it ends with
                        // that instead of waiting out its deadline.
                        if let Some(refusal) = cer.take_refusal() {
                            sio.emit("signal", json!({ "to": from, "data": refusal })).await.ok();
                        }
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
                    if let Some(dk) = conn.link(&from).and_then(|l| l.swept_key()) {
                        if super::control_links::check_peer_cut(access_cache, &dk) {
                            super::control_links::drop_cut_link_on_bind(conn, &from, access_cache, log.as_ref());
                            return Ok(Step::NextPass);
                        }
                    }
                    // A key the link only claims (inferred from its record
                    // by the pair secret) is not proven: the challenge goes
                    // to every link whose key is unproven, known or not.
                    let proven = conn.link(&from).is_some_and(|l| l.is_proven());
                    if !proven {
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
                if abort_why == crate::recv::ceremony::OLD_PEER {
                    *recv_old_peer = true;
                }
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
        Ok(Step::Proceed)
    }
}
