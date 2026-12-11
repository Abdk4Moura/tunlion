//! Fleet control messages: hellos, nonces, announces, grants and the roster.

use super::*;

/// A link nonce as peers send it: standard base64, padding optional (what
/// `filament_overlay::unb64` reads), decoded here so fleet admission does not
/// need the overlay crate.
#[cfg(any(feature = "mesh", feature = "fleet"))]
fn nonce_from_b64(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|e| anyhow!("bad base64 nonce: {e}"))
}

impl RecvLoop<'_> {
    /// `Some("l3-nonce")`: the challenge a fleet hello is bound to on a link
    /// without an exporter. Fleet admission needs it with or without the L3
    /// overlay; only the announce below is the overlay's.
    #[cfg(any(feature = "mesh", feature = "fleet"))]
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
                #[cfg_attr(not(feature = "mesh"), allow(unused_variables))]
                ref l3,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        match v["nonce"].as_str().map(nonce_from_b64) {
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
        // The hello's certificate names an owner other than this one.
        let cross_owner = identity::DeviceCert::from_json(&v["cert"])
            .zip(ports.identity.fleet_owner_pub())
            .is_some_and(|(c, owner)| c.user_pub != owner);
        let sibling_link = crate::recv::fleet::shaped_link(
            &conn,
            &pid,
            ports.identity.fleet_rv().as_deref(),
        );
        // Asked only for another owner's hello on a fleet-shaped link: the key
        // that hello proved on THIS link, when its certificate VERIFIES as
        // another owner's (signed by the user key it names, which is not
        // ours), and this device's access mesh counts that key. Read from the
        // snapshot published off the loop: never the store or its file lock
        // here. A hello of this owner never reaches this; an unverifiable
        // certificate is not "another owner" and is handled as before.
        let vouched_key: Option<[u8; 32]> = if sibling_link && cross_owner {
            owner.as_ref().and_then(|mine| {
                let now_s = identity::now_secs();
                hello_cbs
                    .iter()
                    .find_map(|cb| fleet::other_owner_hello(&v, cb, mine, now_s).ok())
                    .filter(|peer| access_cache.mesh_vouches_now(peer))
            })
        } else {
            None
        };
        let mesh_vouched = vouched_key.is_some();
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
                let own_overlay: Option<[u8; 32]> = host.overlay_pubkey().ok();
                #[cfg(not(feature = "mesh"))]
                let own_overlay: Option<[u8; 32]> = None;
                // Known in every build, the fleet-only Android core included.
                let own_cert_key: Option<[u8; 32]> = ports.identity.local_device_cert().map(|c| c.device_pub);
                match verdict {
                    // A verified hello carrying this device's own key
                    // is never admitted as a peer.
                    Ok(ok) if fleet_bind::is_own_hello(&ok.device_pub, own_overlay, own_cert_key) => {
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
                    // Frozen or removed in the access store: refused BEFORE any
                    // admission, so nothing records or announces the device.
                    Ok(ok) if super::control_links::check_peer_cut(access_cache, &ok.device_pub) => {
                        fleet_unlisted_hellos.remove(&pid);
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
                        sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                        log.say(&format!(
                            "refused fleet-hello from {pid}: frozen or removed in access store (device revoked)"
                        ));
                    }
                    Ok(ok) => {
                        fleet_unlisted_hellos.remove(&pid);
                        // verified_name is resolved from the PROVEN
                        // certificate key, never
                        // from the name the peer sent. A peer that could
                        // name itself could name itself after a device
                        // that holds grants.
                        let proven_name =
                            ports.identity.device_name_for_pub(&ok.device_pub);
                        // The verdict, stamped with the binding epoch it
                        // was earned on, and the link's sibling standing.
                        // Admission carries no capability: what the
                        // sibling may do here is the access engine's
                        // decision, keyed by the proven device key.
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
                        // Local discovery (#932): once the sibling's identity
                        // is proven it gets our addresses, so it can find us
                        // again with no server. Never before: the fleet-secret
                        // MAC alone proved membership only. On first contact
                        // the name comes with the index write instead
                        // (StoreDone::FleetIndexed), which sends it then.
                        if fresh {
                            crate::lan_glue::hello_if_proven(conn, &pid);
                            // This device's lockdown, for its sibling's
                            // devices list: information only.
                            if let Some(t) = conn.transport_of(&pid) {
                                let _ = t
                                    .send_control(&crate::lockdown_remote::state_frame(crate::access_gate::lockdown()))
                                    .await;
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
                                        store_lane.write("fleet index", move || {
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
                        super::control_links::queue_gossip_hello_with(
                            host,
                            store_lane,
                            access_cache,
                            &pid,
                            ok.device_pub,
                        );
                    }
                    // Another owner's device that this device's access mesh
                    // counts (a key member, or the mesh's own devices seen
                    // from a key member): the mesh vouches for the link, not
                    // the fleet. Nothing is admitted; the link stays.
                    Err(e) if crate::recv::fleet::rejected_hello_action(sibling_link, cross_owner, mesh_vouched)
                        == crate::recv::fleet::RejectedHello::KeepForMesh =>
                    {
                        // The key the hello proved on this link goes on the
                        // link (no fleet standing), so the cut and lapse
                        // sweeps end the link when its membership ends.
                        if let Some(proved) = vouched_key {
                            conn.note_announced_key(&pid, proved);
                            log.say_folded(&format!(
                                "a device of another owner ({}) is connected through your mesh: it stays connected as a member of the mesh, not as one of your devices",
                                &hex::encode(proved)[..16]
                            ));
                        }
                        fleet_hello_note(
                            log.as_ref(),
                            fleet_trace.as_deref(),
                            &format!("fhello-verdict {fhello_ctx} outcome=kept-for-mesh why={:?}", e.to_string()),
                        );
                    }
                    // A paired link carries its own, pairwise, authority: a
                    // hello that is not this owner's (a device of another
                    // owner, paired by code, answers every nonce) admits
                    // nothing and ends nothing there.
                    Err(e) if crate::recv::fleet::rejected_hello_action(sibling_link, cross_owner, mesh_vouched)
                        == crate::recv::fleet::RejectedHello::Ignore =>
                    {
                        log.debug(&format!("fleet-hello from {pid} ignored on a paired link: {e}"));
                        fleet_hello_note(
                            log.as_ref(),
                            fleet_trace.as_deref(),
                            &format!(
                                "fhello-verdict {fhello_ctx} outcome=ignored why={:?}",
                                e.to_string()
                            ),
                        );
                    }
                    Err(e) if crate::recv::fleet::rejected_hello_action(sibling_link, cross_owner, mesh_vouched)
                        == crate::recv::fleet::RejectedHello::Unadmit =>
                    {
                        log.debug(&format!("fleet-hello from {pid} failed on a paired link; its fleet standing ends: {e}"));
                        fleet_hello_note(
                            log.as_ref(),
                            fleet_trace.as_deref(),
                            &format!("fhello-verdict {fhello_ctx} outcome=unadmitted why={:?}", e.to_string()),
                        );
                        fleet_verified.remove(&pid);
                        fleet_standing.forget(&pid);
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
                ref priority_lane,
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
                                // The name the link PROVED, if any. A presence
                                // name chose itself: it never selects a device
                                // record, a pinned certificate or a provisional
                                // identity (a key-joined runner calling itself
                                // after a paired device must neither be refused
                                // as that device nor clear its provisional).
                                let anchor = anchor_name(conn.link(&pid));
                                // The overlay name (served to native tools and dial) is
                                // proved, or key-derived: never the name a
                                // presence chose for itself.
                                let l3_name = crate::mesh::l3_peer_name(anchor.as_deref(), &ann.pubkey);
                                let who = anchor.clone().unwrap_or_else(|| l3_name.clone());
                                // Subnet routes, after the peer is on
                                // the overlay. Three conditions, in
                                // increasing cost: the advertisement
                                // must be SIGNED (verify_routes, which
                                // also covers seq so a withdrawn prefix
                                // cannot be resurrected), this machine
                                // must ACCEPT routes from this device,
                                // and the owner must have GRANTED each
                                // prefix by name. NO EMPTY-SET SHORTCUT:
                                // an announce carrying no routes is a
                                // WITHDRAWAL, and set_peer_subnets is a
                                // full restatement.
                                //
                                // Everything past this point that touches
                                // disk (the pinned-cert read, the
                                // provisional promotion write, the access
                                // store grant wait) runs on the priority
                                // store lane, never here: inline, the
                                // promotion's locked backup+fsync write
                                // parked this loop for 1.2-12 s under load
                                // (the l3-announce loop-budget overruns).
                                // The route installs when the lane hands
                                // the check back, for the same transport
                                // generation and sequence (store_done.rs).
                                let advertised = ann.verify_routes(&cb);
                                let idev = conn.authenticated_device_key(&pid);
                                let Some(link) = conn.link(&pid) else {
                                    return Ok(Step::NextPass);
                                };
                                let transport_id = link.transport_id;
                                let store = ports.store.clone();
                                let identity = ports.identity.clone();
                                let host = host.clone();
                                let access_cache = access_cache.clone();
                                let (pid2, ann2, t2, cb2, who2, l3_name2, anchor2) = (
                                    pid.clone(),
                                    ann.clone(),
                                    t.clone(),
                                    cb.clone(),
                                    who.clone(),
                                    l3_name.clone(),
                                    anchor.clone(),
                                );
                                priority_lane.write("l3-announce check", move || {
                                    let outcome = announce_store_check(
                                        &store,
                                        &identity,
                                        &host,
                                        &access_cache,
                                        anchor2.as_deref(),
                                        &who2,
                                        &ann2.pubkey,
                                        idev,
                                        &advertised,
                                    );
                                    StoreDone::L3AnnounceChecked(L3AnnounceChecked {
                                        pid: pid2,
                                        transport_id,
                                        transport: t2,
                                        ann: ann2,
                                        ip,
                                        cb: cb2,
                                        who: who2,
                                        l3_name: l3_name2,
                                        outcome,
                                    })
                                });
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
        let proved = self.peer_device_key(&pid);
        let self_key = self.host.device_pubkey_bytes();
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
                // And it is acted on only from a link that proved that very
                // key, addressed to this owner, near now: a copy relayed by
                // another peer, sent to another owner or replayed later is
                // refused. Never about this device itself (self_guard).
                let checked = ports.identity.verify_depart(&dpub_arr, msg, &sig_arr).and_then(|()| {
                    if proved != Some(dpub_arr) {
                        return Err("the link did not prove that device key");
                    }
                    crate::recv::membership::depart_is_current(
                        &dpub_arr,
                        msg,
                        ports.identity.owner_pub_for_resources().as_ref(),
                        filament_id::now_secs(),
                    )
                });
                if let Err(why) = checked {
                    log.say(&format!(
                        "{} refused a depart request from {pid}: {why}",
                        log.paint(Tone::Warn, "!")
                    ));
                } else if !crate::self_guard::refuse_claim_about(self_key.as_ref(), &dpub_arr, "depart request", &pid) {
                    // A locked read-modify-write of devices.json
                    // with an fsync: off the loop, in order
                    // (StoreLane). The ack goes out when it is
                    // done, as before.
                    let (store, pid) = (ports.store.clone(), pid.clone());
                    store_lane.write("depart", move || StoreDone::Departed {
                        name: store.mark_lapsed_now(&dpub_arr),
                        pid,
                    });
                }
            }
        }
    }


    /// `Some("roster")`.
    pub(in crate::recv::dispatch) fn on_roster(
        &mut self,
        v: Value,
    ) {
        let RecvLoop {
            ref mut ports,
            reads: StoreReads {
                ref priority_lane,
                ..
            },
            ..
        } = *self;
        // A newer roster is stored (a tmp write, an fsync and a
        // rename) before it counts: off the loop, in order, on the
        // priority lane (a roster that drops a device revokes it, so it
        // never waits behind gossip or LAN work on the store lane). What it means for the loop is applied when
        // the write is done. The certificate it is checked
        // against is read there too.
        let (identity, v, now) = (ports.identity.clone(), v.clone(), identity::now_secs());
        priority_lane.write("roster", move || StoreDone::RosterStored {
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

/// The store side of one verified `l3-announce`, run on the priority store
/// lane (a blocking thread), never on the event loop: the pinned-cert
/// check, the provisional promotion write, and the route-grant decision.
/// Inline, the promotion's locked devices.json backup+fsync write parked
/// the loop for 1.2-12 s under load. Pure apart from the store calls.
#[cfg(feature = "mesh")]
fn announce_store_check(
    store: &Arc<dyn crate::recv::ports::RecvStore>,
    identity: &Arc<dyn crate::recv::ports::RecvIdentity>,
    host: &Arc<dyn crate::host::HostServices>,
    access_cache: &crate::access_store::SharedAccessStore,
    anchor: Option<&str>,
    who: &str,
    pubkey: &[u8; 32],
    idev: Option<[u8; 32]>,
    advertised: &[String],
) -> L3AnnounceOutcome {
    // Pinned-certificate and provisional-identity steps exist only for a
    // link that proved a petname; an unproved link's announce key is
    // self-certifying and selects no record.
    if let Some(who) = anchor {
        // Verify-order fix: overlay key vs pinned cert check happens HERE
        // at overlay establishment, not at expose time. Possession-proven
        // key already committed at expose time (provisional). On mismatch,
        // tear down with named error, never overwrite anchor. Durable
        // trust is written ONLY after this check passes.
        let p = store.devices_path();
        if let Ok(raw) = std::fs::read_to_string(&p) {
            if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&raw) {
                if let Err(e) = identity::check_overlay_against_pinned_cert(&arr, who, pubkey) {
                    identity.clear_provisional_identity(who);
                    return L3AnnounceOutcome::RefuseMismatch(e.to_string());
                }
            }
        }
        // Promote provisional identity to durable if present and matches
        // overlay key.
        if let Some(prov_cert) = identity.load_provisional_identity(who) {
            if let Err(e) = identity::provisional_promote_ok(&prov_cert, pubkey) {
                identity.clear_provisional_identity(who);
                return L3AnnounceOutcome::RefusePromote {
                    who: who.to_string(),
                    message: e.to_string(),
                };
            }
            // For promote, use Device-scope as fixed convention for pair.
            let scope = filament_id::IntroScope::Device.to_byte();
            match store.promote_provisional_identity(who, &prov_cert, scope) {
                Ok(_) => {
                    identity.clear_provisional_identity(who);
                }
                Err(e) => {
                    identity.clear_provisional_identity(who);
                    return L3AnnounceOutcome::RefuseTakeover { message: e.to_string() };
                }
            }
        }
    }
    let accept = host
        .settings_get_str_for("accept-routes", Some(who))
        .map(|v| v == "on" || v == "true")
        .unwrap_or(false);
    // Every prefix in ONE wait for the store. A busy store is no answer:
    // the routes installed stay as they are, and the next announce decides.
    let grants = match crate::access_gate::routes_via(host.as_ref(), access_cache, idev, advertised) {
        Ok(g) => g,
        Err(crate::access_gate::StoreBusy) => return L3AnnounceOutcome::Busy,
    };
    let granted = |cidr: &str| advertised.iter().zip(&grants).any(|(c, g)| *g && c == cidr);
    let RouteAcceptance {
        accepted,
        declined,
    } = accept_advertised(
        advertised,
        RoutePolicy {
            accept_routes: accept,
            granted: &granted,
        },
    );
    L3AnnounceOutcome::Proceed {
        accepted,
        declined,
        accept,
        advertised_len: advertised.len(),
    }
}

/// The name whose device record, pinned certificate and provisional
/// identity an overlay announce on this link may touch: the petname the link
/// PROVED, and nothing for a link that proved none. Pure.
#[cfg(feature = "mesh")]
pub(crate) fn anchor_name(link: Option<&crate::conn::Link>) -> Option<String> {
    link.and_then(|l| l.verified_name.clone())
}

#[cfg(feature = "mesh")]
pub(in crate::recv::dispatch) fn record_verified_announce_if(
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
    use super::*;
    use filament_id::DeviceCert;
    use crate::recv::ports::{RecvIdentity, RecvStore};

    fn fail() -> ! {
        panic!("this test capability was not expected to be called")
    }
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DummyTransport;

    #[async_trait::async_trait]
    impl Transport for DummyTransport {
        async fn send_control(&self, _msg: &Value) -> anyhow::Result<()> {
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        async fn flush(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1024
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    fn dummy_transport() -> Arc<dyn Transport> {
        Arc::new(DummyTransport)
    }

    fn dummy_announce() -> filament_overlay::Announce {
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(
            &ring::rand::SystemRandom::new(),
        )
        .unwrap();
        let id = filament_overlay::Identity::from_pkcs8(pkcs8.as_ref()).unwrap();
        id.announce(1, b"cb")
    }

    /// A provisional identity that is always there to promote.
    struct SlowIdentity {
        cert: Option<DeviceCert>,
        cleared: Arc<AtomicUsize>,
    }

#[async_trait::async_trait]
    impl RecvIdentity for SlowIdentity {
        async fn issue_proven_challenge_and_hold(
            &self,
            _: &Conn,
            _: &str,
            _: &Arc<dyn Transport>,
            _: &Arc<std::sync::Mutex<HashMap<String, (Arc<dyn Transport>, Instant)>>>,
            _: &mut HashMap<String, ([u8; 32], Instant, [u8; 32])>,
        ) {
            fail()
        }
        async fn respond_to_identity_challenge(&self, _: &Arc<dyn Transport>, _: &Value, _: Option<(String, String)>) {
            fail()
        }
        fn verify_identity_expose(
            &self,
            _: &Conn,
            _: &str,
            _: &Value,
            _: &HashMap<String, ([u8; 32], Instant, [u8; 32])>,
            _: Option<(&str, &str)>,
        ) -> Option<DeviceCert> {
            fail()
        }
        fn record_exposed_identity(&self, _: &str, _: &DeviceCert) -> ExposeRecord {
            fail()
        }
        fn store_provisional_identity(&self, _: &str, _: &DeviceCert) -> anyhow::Result<()> {
            fail()
        }
        fn load_provisional_identity(&self, _: &str) -> Option<DeviceCert> {
            self.cert.clone()
        }
        fn clear_provisional_identity(&self, _: &str) { self.cleared.fetch_add(1, Ordering::SeqCst); }
        fn local_device_cert(&self) -> Option<DeviceCert> {
            None
        }
        async fn maybe_request_cert_renewal(&self, _: &Conn, _: &str) {}
        fn renew_device_cert(&self, _: &[u8; 32]) -> CertRenewal {
            CertRenewal::Refused
        }
        fn adopt_renewed_cert(&self, _: &Value) {}
        async fn respond_to_auth_key_enroll_request(&self, _: &mut Conn, _: String, _: Value) {}
        async fn handle_auth_key_enroll_response(&self, _: &mut Conn, _: String, _: Value) {}
        fn gate_settle_ms(&self) -> u64 {
            0
        }
        fn hold_expired(&self, _: Instant) -> bool {
            true
        }
        async fn resend_identity_challenge(
            &self,
            _: &Arc<dyn Transport>,
            _: &str,
            _: &HashMap<String, ([u8; 32], Instant, [u8; 32])>,
        ) -> bool {
            false
        }
        fn device_name_for_pub(&self, _: &[u8; 32]) -> Option<String> {
            None
        }
        fn device_cert_revoked(&self, _: &[u8; 32]) -> bool {
            false
        }
        fn device_tombstoned(&self, _: &[u8; 32]) -> bool {
            false
        }
        fn sibling_admissible(&self, _: &[u8; 32]) -> bool {
            false
        }
        fn owner_pub_for_resources(&self) -> Option<[u8; 32]> {
            None
        }
        fn reinvite_for(&self, _: &[u8; 32]) -> Option<crate::refusal::Reinvite> {
            None
        }
        fn reinvite_refusal(
            &self,
            refusal: crate::refusal::Refusal,
            _: Option<&[u8; 32]>,
        ) -> crate::refusal::Refusal {
            refusal
        }
        fn enroll_channel(&self, _: &[u8; 32]) -> String {
            String::new()
        }
        fn is_armed(&self) -> bool {
            false
        }
        fn verify_and_store_roster(&self, _: &Value, _: &[u8; 32], _: u64) -> anyhow::Result<bool> {
            Ok(false)
        }
        fn verify_depart(
            &self,
            _: &[u8; 32],
            _: &str,
            _: &[u8; 64],
        ) -> std::result::Result<(), &'static str> {
            Err("this capability was not expected to be called")
        }
        fn fleet_channel(&self) -> Option<String> {
            None
        }
        fn fleet_rv(&self) -> Option<String> {
            None
        }
        fn is_fleet_channel(&self, _: &str) -> bool {
            false
        }
        fn make_fleet_hello(&self, _: &[u8], _: &str) -> anyhow::Result<Value> {
            fail()
        }
        fn fleet_owner_pub(&self) -> Option<[u8; 32]> {
            None
        }
    }

    /// A store whose promotion write takes two seconds, like an fsync
    /// stall under load.
    struct SlowStore {
        promoted: Arc<AtomicUsize>,
    }

#[async_trait::async_trait]
    impl RecvStore for SlowStore {
        fn devices_path(&self) -> PathBuf {
            PathBuf::new()
        }
        fn devices_touch(
            &self,
            _: &str,
            _: Option<std::net::Ipv6Addr>,
            _: Option<std::net::Ipv4Addr>,
        ) {
        }
        fn devices_remove(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        fn devices_store(&self, _: &str, _: &str) -> anyhow::Result<String> {
            fail()
        }
        fn devices_store_new(&self, _: &str, _: &str, _: Option<&str>) -> anyhow::Result<String> {
            fail()
        }
        fn device_was_introduced(&self, _: &str) -> bool {
            false
        }
        fn devices_sweep_lapsed(&self, _: u64) -> usize {
            0
        }
        fn devices_upsert_atomic(
            &self,
            _: &str,
            _: Option<&str>,
            _: Option<&DeviceCert>,
            _: Option<&[String]>,
            _: Option<u8>,
            _: Option<&str>,
            _: Option<(&[String], u64, u64, u64)>,
            _: bool,
        ) -> anyhow::Result<String> {
            fail()
        }
        fn promote_provisional_identity(
            &self,
            _: &str,
            _: &DeviceCert,
            _: u8,
        ) -> anyhow::Result<()> {
            std::thread::sleep(std::time::Duration::from_secs(2));
            self.promoted.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn mark_lapsed_now(&self, _: &[u8; 32]) -> Option<String> {
            None
        }
        fn sanitize_device_name(&self, name: &str) -> String {
            name.to_string()
        }
        fn devices_find_by_device_pub(&self, _: &[u8; 32]) -> Option<Value> {
            None
        }
    }


    /// A key-joined runner that calls itself after a paired device: its
    /// presence name selects no record (no pinned-certificate refusal, no
    /// provisional identity touched); only a proved petname does.
    #[tokio::test]
    async fn an_unproved_link_named_after_a_record_selects_no_record() {
        use crate::host::NoHost;
        use std::sync::Arc;
        let host: Arc<dyn crate::host::HostServices> = Arc::new(NoHost);
        let mut l = crate::shell_gate::link_fixture::link(host.clone(), None, None);
        l.name = "dvps-sim".into();
        l.verified_name = None;
        assert_eq!(super::anchor_name(Some(&l)), None, "a presence name is no anchor");
        assert_eq!(l.shown(), "dvps-sim", "the name the old path looked records up by");
        l.verified_name = Some("dvps-sim".into());
        assert_eq!(super::anchor_name(Some(&l)).as_deref(), Some("dvps-sim"), "a proved petname is");
        assert_eq!(super::anchor_name(None), None);
    }

    /// The immediate announce path runs the pinned-certificate and
    /// provisional-identity steps only under a proved name.
    #[test]
    fn record_steps_on_the_announce_path_run_only_under_a_proved_name() {
        let src = include_str!("control_fleet.rs").replace("\r\n", "\n");
        let src = &src[..src.find("#[cfg(all(test, feature = \"mesh\"))]\nmod tests").unwrap()];
        let helper = src.find("fn announce_store_check(").expect("the off-loop check");
        let gate = src[helper..].find("if let Some(who) = anchor {").expect("the gate") + helper;
        for step in [
            concat!("check_overlay_", "against_pinned_cert("),
            concat!("load_provisional_", "identity("),
            concat!("clear_provisional_", "identity("),
            concat!("promote_provisional_", "identity("),
        ] {
            let first = src.find(step).unwrap_or_else(|| panic!("{step} gone"));
            assert!(first > gate, "{step} runs before the proved-name gate");
        }
        assert!(!src.contains(concat!(".map(|l| l.", "shown()")), "a presence name selects a record again");
    }
    /// The announce store check runs on the priority lane: with a store
    /// whose promotion write takes two seconds (an fsync stall), queueing
    /// the check returns at once, the caller's loop-budget iteration does
    /// not trip, and the check still completes with the promotion done.
    #[tokio::test]
    async fn a_slow_store_check_never_holds_the_announce_caller() {
        use crate::host::NoHost;
        use std::sync::Arc;

        let pubkey = [7u8; 32];
        let cert = DeviceCert {
            device_pub: pubkey,
            user_pub: pubkey,
            expires: u64::MAX,
            issued: 0,
            sig: [0; 64],
        };
        let cleared = Arc::new(AtomicUsize::new(0));
        let identity: Arc<dyn RecvIdentity> = Arc::new(SlowIdentity {
            cert: Some(cert),
            cleared: cleared.clone(),
        });
        let promoted = Arc::new(AtomicUsize::new(0));
        let store: Arc<dyn RecvStore> = Arc::new(SlowStore {
            promoted: promoted.clone(),
        });
        let host: Arc<dyn crate::host::HostServices> = Arc::new(NoHost);
        let cache = crate::access_store::SharedAccessStore::default();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let lane = super::super::store_lane::StoreLane::start(tx);

        let mut budget = crate::recv::loop_budget::IterationBudget::new(
            std::time::Duration::from_secs(1),
            false,
            None,
        );
        budget.enter("handler");
        let started = std::time::Instant::now();
        let (store2, identity2, host2, cache2) =
            (store.clone(), identity.clone(), host.clone(), cache.clone());
        lane.write("l3-announce check", move || {
            let outcome = announce_store_check(
                &store2,
                &identity2,
                &host2,
                &cache2,
                Some("boxa"),
                "boxa",
                &pubkey,
                None,
                &[],
            );
            StoreDone::L3AnnounceChecked(L3AnnounceChecked {
                pid: "p".to_string(),
                transport_id: 1,
                transport: dummy_transport(),
                ann: dummy_announce(),
                ip: std::net::Ipv6Addr::LOCALHOST,
                cb: Vec::new(),
                who: "boxa".to_string(),
                l3_name: "boxa".to_string(),
                outcome,
            })
        });
        let queued_in = started.elapsed();
        let exceeded = budget.finish();
        assert!(exceeded.is_none(), "queueing tripped the loop budget: {exceeded:?}");
        assert!(queued_in < std::time::Duration::from_millis(500), "queueing took {queued_in:?}");

        let done = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let mut taken = lane.take_done();
                if !taken.is_empty() {
                    return taken.remove(0);
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the slow check never completed");
        match done {
            StoreDone::L3AnnounceChecked(checked) => {
                assert!(
                    matches!(checked.outcome, L3AnnounceOutcome::Proceed { .. }),
                    "the slow promotion did not proceed"
                );
            }
            _other => panic!("unexpected completion kind"),
        }
        assert_eq!(promoted.load(Ordering::SeqCst), 1, "the promotion never ran");
        assert!(cleared.load(Ordering::SeqCst) >= 1, "the provisional was never cleared");
    }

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

        assert!(record_verified_announce_if(&mut l3_verified, &pid, &ann, good_cb, true));
        assert_eq!(l3_verified.get(&pid).copied(), Some(id.public_key_bytes()));
    }
}

#[cfg(all(test, any(feature = "mesh", feature = "fleet")))]
mod nonce_tests {
    use super::nonce_from_b64;
    use base64::Engine as _;

    #[test]
    fn a_nonce_reads_padded_or_not() {
        let n: Vec<u8> = (0u8..32).collect();
        let padded = base64::engine::general_purpose::STANDARD.encode(&n[..31]);
        assert!(padded.ends_with('='));
        assert_eq!(nonce_from_b64(&padded).unwrap(), n[..31].to_vec());
        assert_eq!(nonce_from_b64(padded.trim_end_matches('=')).unwrap(), n[..31].to_vec());
        assert!(nonce_from_b64("not base64!").is_err());
    }
}
