//! A link's control channel is ready: the hellos, challenges and replays it starts.

use super::*;

impl RecvLoop<'_> {
    /// `Ev::ChannelReady(pid, t)`.
    pub(in crate::recv::dispatch) async fn on_channel_ready(
        &mut self,
        pid: String,
        t: Arc<dyn Transport>,
        event_source: Option<net::SourceId>,
    ) -> Result<()> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref mut l2_enabled,
            run: RunArgs {
                yes,
                daemon,
                ref fleet_trace,
                ..
            },
            claim: CodeClaim {
                recv_code_path,
                ref recv_pake_template,
                ref mut identity_nonces,
                ref mut recv_pake_done,
                ref mut code_authority_cache,
                recv_pake_budget,
                ref mut recv_pake_overall_deadline,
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
                ref mut fleet_verified,
                ref mut fleet_standing,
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
                ref mut l3_claims,
                #[cfg(feature = "mesh")]
                ref mut l3_route,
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
            if let Some(dk) = conn.link(&pid).and_then(|l| l.swept_key()) {
                if super::control_links::check_peer_cut(access_cache, &dk).refuses() {
                    conn.cut_link(&pid, None);
                    return Ok(());
                }
            }
            // A key the link only claims (inferred from its record by the
            // pair secret) is not proven: the challenge goes to every link
            // whose key is unproven, known or not.
            let proven = conn.link(&pid).is_some_and(|l| l.is_proven());
            if !proven {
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
        crate::recv::spawn_control_send(t.clone(), caps_message(*l2_enabled, daemon), Some((&conn, &pid)));
        // Local discovery: every time a paired device links, by any
        // route, tell it every address we have, so it can find us later
        // with no server (spec section 8). Only to a proven identity; a
        // sibling's is proven by its fleet-hello, and gets the hello then.
        if let (Some(svc), true) = (conn.lan.as_ref(), conn.link(&pid).and_then(crate::lan_glue::hello_identity).is_some()) {
            crate::recv::spawn_control_send(t.clone(), svc.hello_json(), Some((&conn, &pid)));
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
        let exchange = crate::recv::fleet::fleet_exchange(
            conn.link(&pid).is_some_and(|l| l.direct),
            crate::recv::fleet::shaped_link(&conn, &pid, &host.pairings()),
            fleet_pending.contains(&pid),
            !fleet_verified.contains(&pid) || fleet_standing.hello_owed(&pid, installed),
            ports.identity.fleet_rv().is_some(),
            access_cache.self_member_now(),
        );
        // A relayed/WebRTC link opens the challenge. Our nonce goes out now;
        // anything we SEND waits until theirs arrives.
        if exchange.send_nonce {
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
            crate::recv::spawn_control_send(
                t.clone(),
                json!({
                    "type": "l3-nonce",
                    "nonce": base64::engine::general_purpose::STANDARD.encode(&nonce),
                }),
                Some((&conn, &pid)),
            );
            let sent = true;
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
                crate::recv::fleet::shaped_link(&conn, &pid, &host.pairings()),
                fleet_verified.contains(&pid),
                t.proof_exporter().is_some(),
                conn.link(&pid)
                    .and_then(|l| l.expected_secret.as_ref().map(|(n, _)| n.clone())),
            ));
        }
        // H1: a DataChannel's binding folds in its DTLS fingerprints.
        let link_fps = link_fingerprints(&conn, &pid).await;
        // Also when the peer is verified but we have not greeted it on
        // THIS binding: its hello for the new binding can be verified
        // before our rotation is processed, and the peer needs ours.
        if exchange.send_hello {
            // Mark it, so the L3 gate and the drop-cleanup track this link
            // even when it arrived via warm-hold rather than presence.
            if cfg!(feature = "fleet") {
                fleet_pending.insert(pid.clone());
            }
            if exchange.hello_now {
                if let Some(sign_cb) = signing_binding(&t, &pid, &bind_theirs, link_fps.as_ref()) {
                    match ports
                        .identity
                        .make_fleet_hello(&sign_cb, &ports.env.display_name)
                    {
                        Ok(hello) => {
                            crate::recv::spawn_control_send(t.clone(), hello, Some((&conn, &pid)));
                            let sent = true;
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
        }
        #[cfg(feature = "mesh")]
        if let Some(l3) = l3.as_ref() {
            if let Some(sign_cb) = signing_binding(&t, &pid, &bind_theirs, link_fps.as_ref()) {
                if let Some(ann) = l3.make_announce(&sign_cb) {
                    crate::recv::spawn_control_send(t.clone(), ann.to_json(), Some((&conn, &pid)));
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
                        let facts = super::super::announce_gate::AnnounceFacts {
                            seq: pending.seq,
                            own_device_key: fleet_bind::is_own_device(&pending.pubkey, host.overlay_pubkey().ok()),
                            key_refused: overlay_key_refused(&ports, host.as_ref(), &pending.pubkey),
                            cut_in_store: super::control_links::check_peer_cut(access_cache, &pending.pubkey).refuses(),
                            route_carries_datagrams: crate::recv::fleet::route_ok(&conn, &pid, pending.relay_datagrams),
                            // The same admission as the live announce
                            // (`announce_store_check`): a route is for an
                            // owner's device, or a link with a pair secret.
                            admission: if crate::recv::fleet::secret_is_pairing(&host.pairings(), conn.link(&pid).and_then(|l| l.pair_secret())) {
                                crate::access_gate::OverlayAdmission::Route
                            } else {
                                access_cache.overlay_admission_now(&pending.pubkey)
                            },
                            seq_fresh: true,
                        };
                        if let super::super::announce_gate::AnnounceVerdict::Refuse(why) =
                            super::super::announce_gate::judge_announce(&facts)
                        {
                            // Our own overlay key, from a peer: never a route
                            // to install. A revoked or forgotten device gets
                            // none either (the overlay key IS the device key).
                            log.debug(&why.log_text(&pid));
                            if let Some(step) = why.fleet_step() {
                                fleet_step(log.as_ref(), daemon, fleet_trace.as_deref(), &conn, &pid, "ignored", step, "none", "none");
                            }
                        } else if l3.accept_seq(&pending.pubkey, pending.seq).await {
                            let l3_name = crate::mesh::l3_peer_name(
                                conn.link(&pid).and_then(|l| l.verified_name.as_deref()),
                                &pending.pubkey,
                            );
                            let v4 = pending.addr_v4();
                            l3.attach_peer(&pid, &l3_name, ip.into(), Some(v4.into()), Some(pending.pubkey), t.clone())
                                .await;
                            l3_verified.insert(pid.clone(), pending.pubkey);
                            // Its routes are decided on the next tick, like
                            // every verified announce's: a replayed announce
                            // that only became a peer left a granted prefix
                            // uninstalled and a refusal unsaid for as long as
                            // the link lived (namespace run 3).
                            l3_claims.claim(&pid, pending.pubkey, &l3_name, pending.verify_routes(&cb), &t);
                            l3_claims.note_facts(&pid, pending.verify_facts(&cb));
                            l3_route.binding_changed();
                            conn.note_announced_key(&pid, pending.pubkey);
                            // Store overlay addresses for `tunlion addr <device>`,
                            // only under a name the link proved.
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
                        } else {
                            log.debug(&super::super::announce_gate::AnnounceRefusal::StaleSequence(pending.seq).log_text(&pid));
                            if super::record_binding_of_admitted_key(l3_verified, &pid, pending, &cb) {
                                let l3_name = crate::mesh::l3_peer_name(
                                    conn.link(&pid).and_then(|l| l.verified_name.as_deref()),
                                    &pending.pubkey,
                                );
                                l3.attach_peer(&pid, &l3_name, ip.into(), Some(pending.addr_v4()), Some(pending.pubkey), t.clone())
                                    .await;
                                l3_route.binding_changed();
                            }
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
            l.carry_transport(t.clone());
            l.presence = Presence::Ready;
            let is_direct = l.direct;
            let direct_route = l.direct_route.clone();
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
                // The words reach and doctor use (RouteKind::reach_words), so a
                // relayed QUIC link reads "relay (tunlion)".
                let label = crate::conn::shown_direct_route(&direct_route, &t);
                log.debug(&format!(
                    "    {}",
                    log.paint(
                        Tone::Dim,
                        &format!("route: {}", crate::route_kind::RouteKind::reach_words(&label))
                    )
                ));
                // Relay honesty (§3.3) holds on a relayed QUIC link too.
                if crate::route_kind::RouteKind::is_relay(&label) {
                    log.critical(&format!("    {}", host.relay_banner()));
                }
            }
        }
        // Warm-reuse readiness: proactively prove our identity to a KNOWN
        // peer on a RELAY/WebRTC link (a DIRECT link is born-verified at
        // adoption, so it skips this). `send_cmd` already does this on its
        // active transfer link (the ChannelReady proof ~5205); the daemon
        // must too, otherwise a passively-held link reaches `✓` but neither
        // end ever sets `verified_name`, so `warm_link_for` rejects it and
        // the FIRST ssh/pty/nc to an idle paired peer eats a full cold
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
                crate::recv::spawn_control_send(t.clone(), json!({ "type": "pair-proof", "mac": mac }), Some((&conn, &pid)));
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
        if let Some(dk) = self.cut_key(&pid) {
            if self.enforce_peer_not_cut(&pid, &dk).await {
                return Ok(());
            }
        }
        Ok(())
    }
}
