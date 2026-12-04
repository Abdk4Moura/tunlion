//! Fleet control messages: hellos, nonces, announces, grants and the roster.

use super::*;

impl RecvLoop<'_> {
    /// `Some("l3-nonce")`.
    #[cfg(feature = "mesh")]
    pub(in crate::recv::dispatch) async fn on_l3_nonce(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref mut ports,
            ref mut conn,
            run: RunArgs {
                daemon,
                ref fleet_trace,
                ..
            },
            fleet: FleetLinks {
                ref mut bind_ours,
                ref mut bind_theirs,
                ref mut bind_retired,
                ref mut fleet_standing,
                ..
            },
            mesh: MeshState {
                ref l3,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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

    /// `Some(fleet::HELLO)`.
    #[cfg(feature = "fleet")]
    pub(in crate::recv::dispatch) async fn on_fleet_hello(
        &mut self,
        pid: String,
        v: Value,
        event_source: Option<net::SourceId>,
    ) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref tx,
            ref sync_tasks,
            run: RunArgs {
                daemon,
                ref fleet_trace,
                ..
            },
            fleet: FleetLinks {
                ref mut bind_ours,
                ref mut bind_theirs,
                ref mut bind_source,
                ref mut bind_resets,
                ref mut bind_retired,
                ref mut fleet_pending,
                ref mut fleet_verified,
                #[cfg(feature = "fleet")]
                ref mut fleet_indexing,
                ref mut fleet_deferred_offers,
                ref mut fleet_unlisted_hellos,
                ref mut fleet_standing,
                ..
            },
            reads: StoreReads {
                ref store_lane,
                ref access_cache,
                ..
            },
            mesh: MeshState {
                ref l3,
                #[cfg(feature = "mesh")]
                ref mut l3_seen,
                #[cfg(feature = "mesh")]
                ref mut l3_verified,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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
                        // Two siblings that dialed each other over local
                        // discovery hold two links: keep the one the lower
                        // device key dialed, on both ends (#932).
                        // A dropped link leaves the way the revoked arm above
                        // makes one leave: its fleet state and any sync task
                        // go with it. If the link this hello came over is the
                        // one dropped, nothing below applies to it.
                        let dups = ports
                            .identity
                            .local_device_cert()
                            .map(|mine| crate::lan_glue::lan_duplicates_for(conn, &mine.device_pub, &ok.device_pub))
                            .unwrap_or_default();
                        let dropped_self = dups.contains(&pid);
                        for dup in dups {
                            log.debug(&format!("lan: closing duplicate link {dup} to the same sibling"));
                            #[cfg(feature = "mesh")]
                            let (l3s, l3v) = (Some(&mut *l3_seen), Some(&mut *l3_verified));
                            #[cfg(not(feature = "mesh"))]
                            let (l3s, l3v) = (None::<&mut HashMap<String, ()>>, None::<&mut HashMap<String, ()>>);
                            forget_dropped_fleet_link(
                                &dup,
                                fleet_pending,
                                fleet_verified,
                                fleet_standing,
                                fleet_deferred_offers,
                                fleet_unlisted_hellos,
                                l3s,
                                l3v,
                            );
                            // Drop first: its close releases a sync task parked in a write.
                            conn.drop_link(&dup);
                            sync_tasks.cancel_sync_for_pid(&dup, log.as_ref()).await;
                        }
                        if dropped_self {
                            // Every arm writes its verdict exactly once.
                            fleet_hello_note(
                                log.as_ref(),
                                fleet_trace.as_deref(),
                                &format!("fhello-verdict {fhello_ctx} outcome=dropped why=duplicate-link"),
                            );
                            return;
                        }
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
                        // route would never form. A route installed
                        // before this admission learns that the peer is
                        // a fleet device now.
                        #[cfg(feature = "mesh")]
                        if let Some(l3) = l3.as_ref() {
                            if let Some(l) = conn.link(&pid) {
                                l3.set_peer_relation(&pid, l.l3_relation());
                            }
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
                        // Local discovery (#932): once the sibling's identity
                        // is proven it gets our addresses, so it can find us
                        // again with no server. Never before: the fleet-secret
                        // MAC alone proved membership only. On first contact
                        // the name comes with the index write instead
                        // (StoreDone::FleetIndexed), which sends it then.
                        if fresh {
                            crate::lan_glue::hello_if_proven(conn, &pid);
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
                            // time under the device's key name. A PROVED
                            // petname replaces it; a claimed name does not
                            // (it stays a key name, in the served names and the gate).
                            #[cfg(feature = "mesh")]
                            if let (Some(l3), Some(name)) =
                                (l3.as_ref(), crate::mesh::fleet_overlay_name(proven_name.as_deref()))
                            {
                                if l3.rename_peer(&pid, &name).await {
                                    l3.refresh_names().await;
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
                        if super::control_links::check_peer_cut(access_cache, &ok.device_pub) {
                            let refusal = crate::refusal::Refusal::new(
                                crate::refusal::Code::CertRevoked,
                                None,
                            );
                            let mut f = json!({ "type": "link-revoked", "reason": refusal.reason });
                            refusal.annotate(&mut f);
                            conn.drop_link_after_refusal(&pid, f);
                            fleet_pending.remove(&pid);
                            fleet_verified.remove(&pid);
                            fleet_standing.forget(&pid);
                            fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                            log.say(&format!(
                                "refused fleet-hello from {pid}: frozen or removed in access store"
                            ));
                            return;
                        }
                        super::control_links::queue_gossip_hello_with(
                            host,
                            store_lane,
                            access_cache,
                            &pid,
                            ok.device_pub,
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

    /// `Some("fleet-rendezvous")`.
    #[cfg(feature = "fleet")]
    pub(in crate::recv::dispatch) async fn on_fleet_rendezvous(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut sio,
            ref mut sess,
            fleet: FleetLinks {
                ref mut fleet_verified,
                ref mut fleet_standing,
                ref mut brokered,
                ..
            },
            revoke: Revocation {
                ref mut revocation_sweep_now,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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

    /// `Some("l3-announce")`.
    #[cfg(feature = "mesh")]
    pub(in crate::recv::dispatch) async fn on_l3_announce(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            run: RunArgs {
                daemon,
                ref fleet_trace,
                ..
            },
            fleet: FleetLinks {
                ref mut bind_ours,
                ref mut fleet_pending,
                ref mut fleet_verified,
                ..
            },
            mesh: MeshState {
                ref l3,
                #[cfg(feature = "mesh")]
                ref mut l3_seen,
                #[cfg(feature = "mesh")]
                ref mut l3_verified,
                ..
            },
            reads: StoreReads {
                ref access_cache,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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
                                ) || super::control_links::check_peer_cut(
                                    access_cache,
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
                                // The overlay name (served to native tools and dial) is
                                // proved, or key-derived: never the name a
                                // presence chose for itself.
                                let l3_name = crate::mesh::l3_peer_name(
                                    conn.link(&pid).and_then(|l| l.verified_name.as_deref()),
                                    &ann.pubkey,
                                );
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
                                let relation = conn
                                    .link(&pid)
                                    .map(|l| l.l3_relation())
                                    .unwrap_or(crate::conn::PeerRelation::Paired);
                                l3.add_peer(
                                    &pid,
                                    &l3_name,
                                    ip.into(),
                                    Some(v4.into()),
                                    relation,
                                    Some(ann.pubkey),
                                    t.clone(),
                                )
                                .await;
                                record_verified_announce_if(l3_verified, &pid, &ann, &cb, true);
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
        Ok(Step::Proceed)
    }

    /// `Some("depart")`.
    pub(in crate::recv::dispatch) fn on_depart(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref mut ports,
            reads: StoreReads {
                ref store_lane,
                ..
            },
            ..
        } = *self;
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

    /// `Some("fleet-grants")`.
    pub(in crate::recv::dispatch) fn on_fleet_grants(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref host,
            ref mut ports,
            reads: StoreReads {
                ref store_lane,
                ..
            },
            ..
        } = *self;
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

    /// `Some("roster")`.
    pub(in crate::recv::dispatch) fn on_roster(
        &mut self,
        v: Value,
    ) {
        let RecvLoop {
            ref mut ports,
            reads: StoreReads {
                ref store_lane,
                ..
            },
            ..
        } = *self;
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
}

#[cfg(feature = "mesh")]
fn record_verified_announce_if(
    l3_verified: &mut HashMap<String, [u8; 32]>,
    pid: &str,
    ann: &Announce,
    cb: &[u8],
    admitted: bool,
) -> bool {
    if admitted && ann.verify(cb).is_ok() {
        l3_verified.insert(pid.to_string(), ann.pubkey);
        return true;
    }
    false
}

#[cfg(all(test, feature = "mesh"))]
mod tests {
    use super::record_verified_announce_if;
    use filament_overlay::{Announce, Identity};
    use std::collections::HashMap;

    #[test]
    fn unverified_announce_stays_in_l3_seen_and_never_enters_l3_verified() {
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(
            &ring::rand::SystemRandom::new(),
        )
        .unwrap();
        let id = Identity::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pid = "peer-1".to_string();
        let good_cb = b"good-channel-binding";
        let wrong_cb = b"wrong-channel-binding";
        let ann = id.announce(1, good_cb);

        let mut l3_seen: HashMap<String, Announce> = HashMap::new();
        let mut l3_verified: HashMap<String, [u8; 32]> = HashMap::new();

        l3_seen.insert(pid.clone(), ann.clone());
        assert!(!record_verified_announce_if(&mut l3_verified, &pid, &ann, wrong_cb, true));
        assert!(l3_seen.contains_key(&pid));
        assert!(!l3_verified.contains_key(&pid));
        assert_eq!(
            super::control_links::resolve_peer_device_key(None, l3_verified.get(&pid).copied()),
            None
        );

        assert!(record_verified_announce_if(&mut l3_verified, &pid, &ann, good_cb, true));
        assert_eq!(l3_verified.get(&pid).copied(), Some(id.public_key_bytes()));
    }
}
