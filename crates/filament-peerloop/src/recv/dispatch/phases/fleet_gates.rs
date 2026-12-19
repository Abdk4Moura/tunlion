//! Fleet state retired with its link, before an event is handled.

use super::*;

impl RecvLoop<'_> {
    /// Fleet state retired with its link, and the questions an event may front
    /// (budget phase `fleet-gates`).
    pub(in crate::recv::dispatch) async fn fleet_gates(&mut self) -> Result<()> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref mut loop_budget,
            run: RunArgs {
                daemon,
                ref fleet_trace,
                ..
            },
            claim: CodeClaim {
                ref mut paired,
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
                ref mut fleet_unverified_said,
                ref mut fleet_pending,
                ref mut fleet_verified,
                ref mut fleet_deferred_offers,
                ref mut fleet_standing,
                ref mut provisional_held,
                ..
            },
            reads: StoreReads {
                ref priority_lane,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        loop_budget.enter("fleet-gates");

        // A fleet verdict, a hello marker and a nonce all belong to the
        // TRANSPORT they were earned on. Links are dropped from several places
        // (health scan, zombie warm link, peer-left, revocation); trusting each
        // site to remember these sets let the periodic health scan keep a dead
        // link's `fleet_verified`, so a replacement that reused the peer id
        // skipped its hello and inherited the old transport's verdict. Retire
        // them centrally for any peer that no longer has a link, so every drop
        // path, including future ones, starts the replacement unverified.
        //
        // `fleet_pending` is the exception in what it is kept for. It is not a
        // verdict: it records that the peer was SEEN on the fleet channel, and
        // it only ever withholds (no route, offers wait, a hello is owed). The
        // presence that sets it starts the peer's WebRTC build OFF the loop, so
        // for a while the peer has a build or a direct attempt but no link yet.
        // Retiring it in that window lost the only evidence that a one-shot
        // dialer's transport-offer (no `ch`) may be answered: the offer was
        // buffered with no pending, the dialer got only an unbindable data
        // channel, and `tunlion shell <sibling>` over the fleet secret timed
        // out as "can't reach" whenever this end's sid sorted higher.
        fleet_pending.retain(|p| conn.connecting_or_linked(p));
        fleet_verified.retain(|p| conn.links.contains_key(p));
        fleet_standing.retain(|p| conn.links.contains_key(p));
        bind_ours.retain(|p, _| conn.links.contains_key(p));
        bind_theirs.retain(|p, _| conn.links.contains_key(p));
        bind_source.retain(|p, _| conn.links.contains_key(p));
        bind_resets.retain(|p, _| conn.links.contains_key(p));
        bind_epoch.retain(|p, _| conn.links.contains_key(p));
        bind_challenge.retain(|p, _| conn.links.contains_key(p));
        bind_retired.retain(|p, _| conn.links.contains_key(p));
        fleet_unverified_said.retain(|(p, _)| conn.links.contains_key(p));
        // The provisional identity record a link's proof wrote ends with the
        // link, on the same pass that retires its other per-link state.
        for pid in provisional_records_to_clear(provisional_held, |p| conn.links.contains_key(p)) {
            provisional_held.remove(&pid);
            let identity = ports.identity.clone();
            priority_lane.write("clear provisional identity", move || {
                identity.forget_exposed_identity(&pid);
                StoreDone::ProvisionalCleared
            });
        }
        // Unverified watchdog, once per link: a fleet-shaped link that has been
        // up this long without a verified hello says what it is still waiting
        // on. Diagnostic only; it changes no state the handshake reads.
        if ports.identity.fleet_rv().is_some() {
            let pairings = host.pairings();
            let stale: Vec<(String, u32, u64)> = conn
                .links
                .iter()
                .filter(|(p, _)| !fleet_verified.contains(*p))
                .filter_map(|(p, l)| {
                    let age = l.established_at?.elapsed().as_secs();
                    (age >= FLEET_UNVERIFIED_SAY_SECS
                        && !fleet_unverified_said.contains(&(p.clone(), l.generation)))
                    .then(|| (p.clone(), l.generation, age))
                })
                .collect();
            for (p, generation, age) in stale {
                if !crate::recv::fleet::shaped_link(&conn, &p, &pairings) {
                    continue;
                }
                fleet_unverified_said.insert((p.clone(), generation));
                let t = conn.transport_of(&p);
                let exporter = t.as_ref().is_some_and(|t| t.channel_binding().is_some());
                let dc = t
                    .as_ref()
                    .is_some_and(|t| t.as_any().is::<net::DataChannelTransport>());
                let fps = if dc && !exporter {
                    link_fingerprints(&conn, &p).await.is_some()
                } else {
                    true
                };
                let waiting = if t.is_none() {
                    "transport"
                } else if !exporter && !bind_theirs.contains_key(&p) {
                    "theirs"
                } else if !fps {
                    "fps"
                } else if !exporter && !bind_ours.contains_key(&p) {
                    "exporter"
                } else {
                    "peer-hello"
                };
                let src = conn
                    .link(&p)
                    .map(|l| format!("{:?}", l.source))
                    .unwrap_or_else(|| "none".into());
                let line = format!(
                    "fleet unverified for {age}s: waiting on {waiting} pid={p} gen={generation} src={src}"
                );
                if daemon {
                    log.say(&line);
                } else {
                    log.debug(&line);
                }
                fleet_trace_append(fleet_trace.as_deref(), &line);
            }
        }
        // A LAN link only the fleet secret opened gets its deadline to verify
        // its fleet-hello, then it is closed: holding the shared secret (as a
        // former member does) must not keep links open with no certificate.
        let now = Instant::now();
        let overdue: Vec<String> = conn
            .links
            .iter()
            .filter(|(_, l)| crate::lan_glue::lan_fleet_overdue(l, now))
            .map(|(p, _)| p.clone())
            .collect();
        for p in overdue {
            log.debug(&format!("lan: closing {p}: its fleet-hello did not verify in time"));
            let _ = conn.retire_link(&p, crate::conn::DropReason::Refused);
        }
        fleet_deferred_offers.retain(|(p, _, _)| conn.links.contains_key(p));

        // C23: questions from links that died (supersede/peer-left) are
        // moot, the sender re-offers on its new link. Purge them so a 'y'
        // can never accept a ghost (the duplicate-stream ENOENT crash).
        if !st.pending.is_empty() {
            let front_id = st.pending.front().map(|(_, v)| v.value["id"].clone());
            st.pending.retain(|(p, _)| conn.links.contains_key(p));
            if st.pending.front().map(|(_, v)| v.value["id"].clone()) != front_id {
                conn.present.clear_sticky();
                if let Some((qpid, qv)) = st.pending.front() {
                    let s = conn.link(qpid).map(|l| l.name.clone()).unwrap_or_default();
                    {
                        let q = offer_question(
                            log.as_ref(),
                            &s,
                            qv.value["name"].as_str().unwrap_or("file"),
                            qv.value["size"].as_u64().unwrap_or(0),
                            *paired,
                        );
                        log.say(&q); // permanent: a new question fronted (C25)
                        front_question(conn.present.as_ref(), log.as_ref(), &q, true);
                        st.question_shown = Instant::now();
                    }
                } else {
                    st.question_open
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        Ok(())
    }
}
