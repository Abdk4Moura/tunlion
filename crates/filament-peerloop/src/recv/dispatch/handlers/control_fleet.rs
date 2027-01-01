//! Fleet control messages: hellos, nonces, announces, grants and the roster.

use super::*;
use crate::recv::fleet::VerifiedHello;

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
    /// The siblings whose named record is owed, looked at again: each is
    /// written through the one decision once the owner's signed name is
    /// readable, and dropped when its link no longer holds the verified hello.
    #[cfg(feature = "fleet")]
    pub(in crate::recv::dispatch) fn retry_owed_sibling_records(&mut self) {
        let RecvLoop {
            ref log,
            ref host,
            ref ports,
            ref conn,
            fleet: FleetLinks { ref fleet_verified, ref mut fleet_indexing, ref mut fleet_record_owed, .. },
            reads: StoreReads { ref store_lane, ref access_cache, .. },
            ..
        } = *self;
        if fleet_record_owed.is_empty() {
            return;
        }
        fleet_record_owed.retain(|_, o| fleet_verified.contains(&o.pid) && conn.links.contains_key(&o.pid));
        let Some(snap) = access_cache.decision_snapshot(&host.config_dir()) else { return };
        let given = crate::access_store::owner_given_names(
            &snap.store,
            host.device_pubkey_bytes().as_ref(),
            &snap.local,
            host.now_secs(),
        );
        let owed: Vec<([u8; 32], OwedRecord)> = fleet_record_owed.drain().collect();
        for (key, o) in owed {
            let record_name = ports.identity.device_name_for_pub(&key);
            let unrecorded = record_name.is_none();
            let (proven_name, may_claim) = sibling_name(Some(&given), &key, record_name);
            let outcome = match sibling_record_decision(true, proven_name, may_claim, unrecorded, &o.claimed) {
                SiblingRecord::Write(shown) => write_sibling_record(
                    &ports.store,
                    store_lane,
                    fleet_indexing,
                    conn,
                    log.as_ref(),
                    &o.pid,
                    key,
                    &shown,
                    o.cert,
                ),
                SiblingRecord::WhenNamed => unreachable!("decided on a fresh snapshot"),
                SiblingRecord::Recorded => "outcome=recorded why=owed-record-already-held".to_string(),
            };
            log.debug(&format!("fhello-index-owed pid={} {outcome} dev={}", o.pid, hex::encode(key)));
        }
    }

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
            ref l2_muxes,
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
                #[cfg(feature = "fleet")]
                ref mut fleet_record_owed,
                ref mut fleet_deferred_offers,
                ref mut fleet_unlisted_hellos,
                ref mut fleet_awaiting_enrol,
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
        // A queued hello is verified against the transport it ARRIVED on,
        // never the link's current transport: a replacement may have moved the
        // link while this frame waited, and its proof is bound to the old one.
        let arrived = arrival_binding(
            &conn,
            &pid,
            event_source,
            bind_ours.get(&pid).map(|n| n.as_slice()),
            bind_retired.get(&pid),
            Instant::now(),
        )
        .await;
        let hello_t = arrived.as_ref().map(|a| a.transport.clone());
        let arrival_fps = arrived.as_ref().and_then(|a| a.fingerprints.clone());
        let hello_cbs = arrived.map(|a| a.candidates).unwrap_or_default();
        let current_fps = link_fingerprints(&conn, &pid).await;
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
            arrival_fps.as_ref(),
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
        // the only kind the access store's membership governs. A paired link
        // carries its own, pairwise, authorization and is unchanged.
        // The hello's certificate names an owner other than this one.
        let cross_owner = identity::DeviceCert::from_json(&v["cert"])
            .zip(ports.identity.fleet_owner_pub())
            .is_some_and(|(c, owner)| c.user_pub != owner);
        let sibling_link = crate::recv::fleet::shaped_link(&conn, &pid, &host.pairings());
        // Asked only for another owner's hello on a fleet-shaped link: the key
        // that hello proved on THIS link, when its certificate VERIFIES as
        // another owner's (signed by the user key it names, which is not
        // ours), and this device's access mesh counts that key. Read from the
        // snapshot published off the loop: never the store or its file lock
        // here. A hello of this owner never reaches this; an unverifiable
        // certificate is not "another owner" and is handled as before.
        // The access store's answer for the key this hello proves on THIS
        // link: one of the owner's own devices. It decides admission whoever
        // issued (or never issued) a certificate; a device that joined through
        // the store has none, and is no stranger to its own mesh for that.
        let store_owned = sibling_link && crate::recv::fleet::hello_store_owned(&v, &hello_cbs, access_cache);
        let vouched_key: Option<[u8; 32]> = if sibling_link && cross_owner && !store_owned {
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
        // A key this store does not know, proved on this fleet-shaped link,
        // with what its hello proved (recv::fleet::hello_refusal decides the
        // refusal from it, if the hello is refused): another owner's
        // certificate, and whether the store holds that owner key, or no
        // certificate at all.
        let refused_key: Option<([u8; 32], crate::recv::fleet::HelloProof)> =
            if sibling_link && !store_owned && !mesh_vouched {
                let hello_cert = identity::DeviceCert::from_json(&v["cert"]);
                match (&hello_cert, owner.as_ref()) {
                    // A self-certified certificate names no owner: a device
                    // that joined with a group join key carries one. It is
                    // this mesh's member once its redemption arrives, never
                    // "another owner's device" (agent demo 2027-01-01).
                    (Some(c), _) if !crate::recv::fleet::names_an_owner(c) => hello_cbs
                        .iter()
                        .find_map(|cb| fleet::proved_key(&v, cb).ok())
                        .map(|k| (k, crate::recv::fleet::HelloProof::SelfCertified)),
                    (Some(c), Some(mine)) if cross_owner => {
                        let now_s = identity::now_secs();
                        hello_cbs.iter().find_map(|cb| fleet::other_owner_hello(&v, cb, mine, now_s).ok()).map(|k| {
                            (k, crate::recv::fleet::HelloProof::OtherOwner { owner_known: access_cache.owner_key_known_now(&c.user_pub) })
                        })
                    }
                    (None, _) => hello_cbs
                        .iter()
                        .find_map(|cb| fleet::proved_key(&v, cb).ok())
                        .map(|k| (k, crate::recv::fleet::HelloProof::NoCertificate)),
                    _ => None,
                }
            } else {
                None
            };
        let refusal = crate::recv::fleet::hello_refusal(
            refused_key.map(|(_, p)| p).unwrap_or(crate::recv::fleet::HelloProof::Unproved),
        );
        match (cb, owner) {
            (Some(cb), owner) if store_owned || owner.is_some() => {
                let now_s = identity::now_secs();
                let check = |cb: &[u8]| crate::recv::fleet::check_hello(&v, cb, owner, store_owned, now_s);
                let mut verdict = check(&cb);
                for (i, alt) in hello_cbs.iter().enumerate().skip(1) {
                    if verdict.is_ok() {
                        break;
                    }
                    verdict = check(alt);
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
                let decision = match &verdict {
                    Ok(ok) => Some(crate::recv::fleet::verified_hello(
                        fleet_bind::is_own_hello(&ok.device_pub, own_overlay, own_cert_key),
                        sibling_link,
                        || super::control_links::check_peer_cut(access_cache, &ok.device_pub).refuses(),
                        || ports.identity.device_cert_revoked(&ok.device_pub),
                        || ports.identity.sibling_admissible(&ok.device_pub, host.now_secs()),
                    )),
                    Err(_) => None,
                };
                match verdict {
                    // A verified hello carrying this device's own key
                    // is never admitted as a peer.
                    Ok(ok) if decision == Some(VerifiedHello::OwnDeviceKey) => {
                        fleet_unlisted_hellos.remove(&pid);
                        conn.note_fleet_hello(&pid, crate::conn::HelloAdmission::Refused);
                        log.debug(&format!(
                            "fleet-hello from {pid} refused: {}",
                            fleet_bind::OWN_DEVICE_KEY
                        ));
                        refuse_hello(
                            log.as_ref(),
                            daemon,
                            fleet_trace.as_deref(),
                            &conn,
                            &pid,
                            &fhello_ctx,
                            fleet_bind::OWN_DEVICE_KEY,
                            &ok.device_pub,
                            hello_cb,
                        );
                        fleet_pending.remove(&pid);
                        fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                        // Drop first: its close releases a sync task parked in a write.
                        conn.retire_link(&pid, crate::conn::DropReason::Refused);
                        sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                    }
                    Ok(ok) if decision == Some(VerifiedHello::NotMember) => {
                        // Certificate fine, the access store does not
                        // hold the key as a member yet: not admitted.
                        // Re-tried when membership arrives over gossip
                        // (see fleet_unlisted_hellos).
                        log.debug(&format!(
                            "fleet-hello from {pid} held: not a member in the access store yet"
                        ));
                        fleet_hello_note(
                            log.as_ref(),
                            fleet_trace.as_deref(),
                            &format!(
                                "fhello-verdict {fhello_ctx} outcome=held why=not-a-member dev={}",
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
                            "not-a-member",
                            hello_cb,
                            &hex::encode(ok.device_pub)[..16],
                        );
                        conn.note_fleet_hello(&pid, crate::conn::HelloAdmission::NotMember);
                        fleet_unlisted_hellos.insert(
                            pid.clone(),
                            DeferredControl {
                                value: v.clone(),
                                source: event_source,
                            },
                        );
                    }
                    // Frozen or removed in the access store: refused BEFORE any
                    // admission, so nothing records or announces the device.
                    // The same verdict also answers a revoked key: the cut
                    // outcome is told with the signed objects that cut it,
                    // and the refusal is recorded once with the key and the
                    // name the hello claimed (`Conn::refuse_key`), the same
                    // record the cut before a hello makes, so a removed key
                    // claiming another record's name is named a squat on
                    // either path (`say_key_refusals`).
                    Ok(ok) if matches!(decision, Some(VerifiedHello::CutInStore | VerifiedHello::Revoked)) => {
                        fleet_unlisted_hellos.remove(&pid);
                        conn.note_fleet_hello(&pid, crate::conn::HelloAdmission::Refused);
                        let cut_in_store = decision == Some(VerifiedHello::CutInStore);
                        log.debug(&format!(
                            "fleet-hello from {pid} refused: device revoked (device {})",
                            hex::encode(ok.device_pub)
                        ));
                        refused_verdict(log.as_ref(), fleet_trace.as_deref(), &fhello_ctx, "device-revoked", &ok.device_pub);
                        if cut_in_store {
                            conn.remember_peer_key(&pid, ok.device_pub);
                            conn.cut_link(&pid, Some((&ok.device_pub, &ok.claimed_name)));
                            fleet_verified.remove(&pid);
                            fleet_standing.forget(&pid);
                            log.say(&format!(
                                "refused fleet-hello from {pid}: frozen or removed in access store (device revoked)"
                            ));
                        } else {
                            conn.refuse_key(&pid, Some(ok.device_pub), Some(&ok.claimed_name));
                            conn.retire_link(&pid, crate::conn::DropReason::Refused);
                        }
                        fleet_pending.remove(&pid);
                        fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                        sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                    }
                    Ok(ok) => {
                        fleet_unlisted_hellos.remove(&pid);
                        conn.note_fleet_hello(&pid, crate::conn::HelloAdmission::Member);
                        // verified_name is resolved from the PROVEN
                        // certificate key, never
                        // from the name the peer sent. A peer that could
                        // name itself could name itself after a device
                        // that holds grants.
                        // An enrolled key goes by the name the owner signed
                        // for it, read from the daemon's published decision
                        // snapshot (no store or file lock on the loop); a
                        // stale snapshot names nothing this hello.
                        let given = access_cache.decision_snapshot(&host.config_dir()).map(|snap| {
                            crate::access_store::owner_given_names(
                                &snap.store,
                                host.device_pubkey_bytes().as_ref(),
                                &snap.local,
                                host.now_secs(),
                            )
                        });
                        let record_name = ports.identity.device_name_for_pub(&ok.device_pub);
                        let unrecorded = record_name.is_none();
                        let (proven_name, may_claim) = sibling_name(given.as_ref(), &ok.device_pub, record_name);
                        // The verdict, stamped with the binding epoch it
                        // was earned on, and the link's sibling standing.
                        // Admission carries no capability: what the
                        // sibling may do here is the access engine's
                        // decision, keyed by the proven device key.
                        let ridden = ridden_links(l2_muxes).await;
                        let admitted = admit_verified_fleet_hello(
                            &mut *conn,
                            &ridden,
                            &mut *fleet_standing,
                            &mut *fleet_verified,
                            &pid,
                            proven_name.clone(),
                            ok.owner_pub,
                            ok.device_pub,
                            ok.cert_expires,
                        );
                        let (fresh, superseded) = match admitted {
                            Ok(admitted) => admitted,
                            // The link is another device than this hello's:
                            // nothing is admitted or recorded.
                            Err(why) => {
                                log.say(&format!("refused fleet-hello from {pid}: {why}"));
                                refuse_hello(
                                    log.as_ref(),
                                    daemon,
                                    fleet_trace.as_deref(),
                                    &conn,
                                    &pid,
                                    &fhello_ctx,
                                    "another-device",
                                    &ok.device_pub,
                                    hello_cb,
                                );
                                fleet_pending.remove(&pid);
                                return;
                            }
                        };
                        for old in &superseded.moved {
                            forget_dropped_fleet_link(
                                &old,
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
                            conn.retire_link(&dup, crate::conn::DropReason::Refused);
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
                                    signing_binding(&t, &pid, &bind_theirs, current_fps.as_ref())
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
                                    current_fps.as_ref(),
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
                            // No record for this key yet: index it, under the
                            // name the owner signed when there is one, else (a
                            // key the snapshot shows not enrolled) the claimed one.
                            // The sibling's named record: one decision, the same
                            // whichever of the hello and the owner's signed name
                            // (the access-store snapshot) comes first
                            // (`sibling_record_decision`, `write_sibling_record`).
                            match sibling_record_decision(given.is_some(), proven_name.clone(), may_claim, unrecorded, &ok.claimed_name) {
                                SiblingRecord::Write(shown) => {
                                    if let Some(cert) = identity::DeviceCert::from_json(&v["cert"]) {
                                        fhello_outcome = write_sibling_record(
                                            &ports.store,
                                            store_lane,
                                            fleet_indexing,
                                            &conn,
                                            log.as_ref(),
                                            &pid,
                                            ok.device_pub,
                                            &shown,
                                            cert,
                                        );
                                    }
                                }
                                SiblingRecord::WhenNamed => {
                                    if let Some(cert) = identity::DeviceCert::from_json(&v["cert"]) {
                                        fleet_record_owed.insert(
                                            ok.device_pub,
                                            OwedRecord { pid: pid.clone(), claimed: ok.claimed_name.clone(), cert },
                                        );
                                    }
                                    fhello_outcome = format!(
                                        "outcome=admitted why=record-owed-stale-snapshot name={:?}",
                                        shown
                                    );
                                }
                                SiblingRecord::Recorded => {}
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
                        // The access-store sync hello is not sent here: the
                        // key this hello proved is now on the link, and
                        // link_sync (phases/upkeep.rs::links_due_hello) sends
                        // the one hello the link instance gets. A hello sent
                        // on every verified fleet hello (a repeat hello on a
                        // verified link too) started a second and third full
                        // reconciliation of the same difference.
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
                        // A member of the mesh is not met as a stranger: the
                        // link stays and says nothing (the verdict line below
                        // records it for the trace).
                        if let Some(proved) = vouched_key {
                            conn.bind_mesh_member(&pid, proved);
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
                        match (refused_key, refusal.said()) {
                            // Not silence: the refusal names its reason, and a
                            // device that may still be enrolled here is
                            // remembered to be greeted again.
                            (Some((k, _)), Some(said)) => {
                                log.say(&format!(
                                    "fleet-hello from {pid} refused: {said} (device {})",
                                    &hex::encode(k)[..16]
                                ));
                                if refusal.regreet() {
                                    fleet_awaiting_enrol.insert(pid.clone(), k);
                                }
                            }
                            _ => log.debug(&format!("fleet-hello from {pid} rejected: {e}")),
                        }
                        fleet_hello_note(
                            log.as_ref(),
                            fleet_trace.as_deref(),
                            &format!(
                                "fhello-verdict {fhello_ctx} outcome=rejected why={:?}",
                                e.to_string()
                            ),
                        );
                        // Refusal is not silence: before the link goes, the
                        // peer gets our own hello on it when this link epoch
                        // has not had one yet, so it judges us as we judged
                        // it. Without it, the side that read the other's
                        // hello first dropped the link before greeting, and
                        // the other side never evaluated anything.
                        if fleet_standing.hello_owed(&pid, link_epoch(&conn, &pid)) {
                            if let Some(t) = conn.transport_of(&pid) {
                                if let Some(sign_cb) =
                                    signing_binding(&t, &pid, &bind_theirs, current_fps.as_ref())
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
                                            if sent { "before-refusal" } else { "send-failed" },
                                            cb_kind(&t),
                                            "none",
                                        );
                                    }
                                }
                            }
                        }
                        fleet_step(
                            log.as_ref(),
                            daemon,
                            fleet_trace.as_deref(),
                            &conn,
                            &pid,
                            "dropped",
                            refusal.step_reason(),
                            hello_cb,
                            &claimed_dev,
                        );
                        fleet_pending.remove(&pid);
                        fleet_deferred_offers.retain(|(p, _, _)| p != &pid);
                        // A device the owner cut redials until it is told why. Say so
                        // (the same refusal the cut itself sends) instead of dropping
                        // it unexplained, which it can only read as a dead link. The
                        // cut key is the one the hello's certificate names: the link
                        // proved none, so a cut that looked for the key on the link
                        // found nothing and the refusal went without the signed
                        // objects that cut it, and the device never learnt it.
                        let cut_claimant = identity::DeviceCert::from_json(&v["cert"])
                            .map(|c| c.device_pub)
                            .filter(|k| access_cache.peer_standing(k).refuses());
                        if let Some(k) = cut_claimant {
                            conn.cut_link(&pid, Some((&k, v["name"].as_str().unwrap_or(""))));
                        } else {
                            // Drop first: its close releases a sync task parked in a write.
                            conn.retire_link(&pid, crate::conn::DropReason::Refused);
                        }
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
                } else if cb.is_none() && arrival_fps.is_none() {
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
                        // claimed_key: a verified fleet hello admits the key with no possession proof recorded; the hello check, not the binding, is the proof here.
                        device_pub: l.claimed_key()?,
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
        event_source: Option<net::SourceId>,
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
                ref bind_retired,
                ..
            },
            mesh: MeshState {
                ref l3,
                #[cfg(feature = "mesh")]
                ref mut l3_seen,
                #[cfg(feature = "mesh")]
                ref mut l3_verified,
                #[cfg(feature = "mesh")]
                ref mut l3_route,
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
        match Announce::from_json(&v) {
            Ok(ann) => {
                l3_seen.insert(pid.clone(), ann.clone());
                // Try to process immediately if transport is available.
                if let Some(l3) = l3.as_ref() {
                    let arrived = arrival_binding(
                        &conn,
                        &pid,
                        event_source,
                        bind_ours.get(&pid).map(|n| n.as_slice()),
                        bind_retired.get(&pid),
                        Instant::now(),
                    )
                    .await;
                    let mut verified = None;
                    let mut refused = None;
                    if let Some(arrived) = arrived {
                        for cb in arrived.candidates {
                            match ann.verify(&cb) {
                                Ok(ip) => {
                                    verified = Some((cb, ip));
                                    break;
                                }
                                Err(e) => refused = Some(e),
                            }
                        }
                    }
                    if let Some(e) = refused.filter(|_| verified.is_none()) {
                        log.debug(&log.paint(
                            Tone::Warn,
                            &format!("  L3 announce rejected: {e}"),
                        ));
                    }
                    match verified.and_then(|(cb, ip)| {
                        conn.transport_of(&pid).map(|t| (t, cb, ip))
                    }) {
                        Some((t, cb, ip)) => {
                                // Seq check AFTER verify, never before, so an
                                // unauthenticated message cannot poison the
                                // last-seen map. verify() proves address-is-key,
                                // channel binding and possession; none of those
                                // stop a GENUINE announce captured on this
                                // channel from being replayed onto it later,
                                // which is an address rollback (see accept_seq).
                                // Looked at here, RECORDED when the route installs
                                // (store_done): a check that is refused or
                                // superseded must not spend the sequence.
                                // Our own overlay key, from a peer, and a key
                                // revoked or cut here (the overlay key IS the
                                // device key) get no route either. The relay
                                // and admission checks are made where the route
                                // installs (store_done) and on the store lane.
                                let facts = super::super::announce_gate::AnnounceFacts {
                                    seq: ann.seq,
                                    own_device_key: fleet_bind::is_own_device(&ann.pubkey, host.overlay_pubkey().ok()),
                                    key_refused: overlay_key_refused(&ports, host.as_ref(), &ann.pubkey),
                                    cut_in_store: super::control_links::check_peer_cut(access_cache, &ann.pubkey).refuses(),
                                    route_carries_datagrams: true,
                                    admission: crate::access_gate::OverlayAdmission::Route,
                                    seq_fresh: l3.seq_is_fresh(&ann.pubkey, ann.seq).await,
                                };
                                if let super::super::announce_gate::AnnounceVerdict::Refuse(why) =
                                    super::super::announce_gate::judge_announce(&facts)
                                {
                                    log.debug(&why.log_text(&pid));
                                    if let Some(step) = why.fleet_step() {
                                        fleet_step(log.as_ref(), daemon, fleet_trace.as_deref(), &conn, &pid, "ignored", step, "none", "none");
                                    }
                                    // Refused only for its sequence: this link's
                                    // binding of a key admitted on another link is
                                    // still recorded; the route is route_link's.
                                    if matches!(why, super::super::announce_gate::AnnounceRefusal::StaleSequence(_))
                                        && record_binding_of_admitted_key(l3_verified, &pid, &ann, &cb)
                                    {
                                        let name = crate::mesh::l3_peer_name(anchor_name(conn.link(&pid)).as_deref(), &ann.pubkey);
                                        l3.attach_peer(&pid, &name, ip.into(), Some(ann.addr_v4()), Some(ann.pubkey), t.clone())
                                            .await;
                                        l3_route.binding_changed();
                                    }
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
                                // The verified announce is a possession proof of
                                // its key on this channel (the overlay key IS the
                                // device key), and it is the first control message
                                // of a link, ahead of the hello: the identity
                                // machine takes the key as proved NOW, so the
                                // admission below asks the one question it always
                                // asks (`authenticated_device_key`) and a member
                                // is not refused for the moment the hello takes.
                                conn.prove_key_from_announce(&pid, ann.pubkey);
                                let idev = conn.authenticated_device_key(&pid);
                                let Some(link) = conn.link(&pid) else {
                                    return Ok(Step::NextPass);
                                };
                                // The secret this link proved, if any. Whether it is a pairing's
                                // is read from the store on the lane, below.
                                let link_secret = link.pair_secret().map(str::to_string);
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
                                let kernel_routes = !l3.is_userspace();
                                priority_lane.write("l3-announce check", move || {
                                    let paired = crate::recv::fleet::secret_is_pairing(&host.pairings(), link_secret.as_deref());
                                    let connected = crate::mesh::route::connected_prefixes();
                                    let outcome = announce_store_check(AnnounceCheck {
                                        store: &store,
                                        identity: &identity,
                                        host: &host,
                                        access_cache: &access_cache,
                                        anchor: anchor2.as_deref(),
                                        who: &who2,
                                        pubkey: &ann2.pubkey,
                                        idev,
                                        paired,
                                        advertised: &advertised,
                                        connected: &connected,
                                        kernel_routes,
                                    });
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
}

/// The store side of one verified `l3-announce`, run on the priority store
/// lane (a blocking thread), never on the event loop: the pinned-cert
/// check, the provisional promotion write, and the route-grant decision.
/// Inline, the promotion's locked devices.json backup+fsync write parked
/// the loop for 1.2-12 s under load. Pure apart from the store calls.
/// The inputs of one announce store check, bundled so the check
/// itself stays a plain fn (and clippy's argument count stays honest).
#[cfg(feature = "mesh")]
pub(in crate::recv::dispatch) struct AnnounceCheck<'a> {
    pub(in crate::recv::dispatch) store: &'a Arc<dyn crate::recv::ports::RecvStore>,
    pub(in crate::recv::dispatch) identity: &'a Arc<dyn crate::recv::ports::RecvIdentity>,
    pub(in crate::recv::dispatch) host: &'a Arc<dyn crate::host::HostServices>,
    pub(in crate::recv::dispatch) access_cache: &'a crate::access_store::SharedAccessStore,
    pub(in crate::recv::dispatch) anchor: Option<&'a str>,
    pub(in crate::recv::dispatch) who: &'a str,
    pub(in crate::recv::dispatch) pubkey: &'a [u8; 32],
    pub(in crate::recv::dispatch) idev: Option<[u8; 32]>,
    /// The link carries a pair secret of its own: it is authenticated by
    /// that pairing, not by the access store.
    pub(in crate::recv::dispatch) paired: bool,
    pub(in crate::recv::dispatch) advertised: &'a [String],
    /// The networks this device is directly connected to, read where the
    /// check runs (`mesh::route::connected_prefixes`).
    pub(in crate::recv::dispatch) connected: &'a [tunlion_access::Prefix],
    /// `mesh::route::RouteFacts::kernel_routes`, read where the check is made.
    pub(in crate::recv::dispatch) kernel_routes: bool,
}

#[cfg(feature = "mesh")]
pub(in crate::recv::dispatch) fn announce_store_check(check: AnnounceCheck<'_>) -> L3AnnounceOutcome {
    let AnnounceCheck { store, identity, host, access_cache, anchor, who, pubkey, idev, paired, advertised, connected, kernel_routes } = check;
    // ONE notion of "one of ours", of its kind: an owner's device may have an
    // overlay route; a member that joined with a group key is a member (no
    // refusal) and has none; a link that proves nothing else (no pair secret)
    // and is no member buys none. The fleet certificate is not a second
    // source: a device whose fleet-hello never verified is still a member if
    // the registry says so.
    if !paired {
        use crate::access_gate::OverlayAdmission;
        match crate::access_gate::peer_overlay(host.as_ref(), access_cache, idev) {
            Err(crate::access_gate::StoreBusy) => return L3AnnounceOutcome::Busy,
            Ok(OverlayAdmission::NotMember) => {
                return L3AnnounceOutcome::RefuseNotMember {
                    message: super::super::announce_gate::AnnounceRefusal::NotMember.message(who),
                };
            }
            Ok(OverlayAdmission::MemberNoRoute) => {
                return L3AnnounceOutcome::MemberNoRoute {
                    message: super::super::announce_gate::AnnounceRefusal::MemberNoRoute.message(who),
                };
            }
            Ok(OverlayAdmission::Route) => {}
        }
    }
    // Pinned-certificate and provisional-identity steps exist only for a
    // link that proved a petname; an unproved link's announce key is
    // self-certifying and selects no record.
    if let Some(who) = anchor {
        // Verify-order fix: overlay key vs pinned cert check happens HERE
        // at overlay establishment, not at expose time. Possession-proven
        // key already committed at expose time (provisional). On mismatch,
        // tear down with named error, never overwrite anchor. Durable
        // trust is written ONLY after this check passes.
        if let Ok(arr) = store.devices_snapshot() {
            if let Err(e) = identity::check_overlay_against_pinned_cert(&arr, who, pubkey) {
                identity.clear_provisional_identity(who);
                return L3AnnounceOutcome::RefuseMismatch(e.to_string());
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
    // Every prefix in ONE wait for the store. A busy store is no answer:
    // the routes installed stay as they are, and the next announce decides.
    // No receiver setting takes part: the owner's grant is the proof a
    // prefix claim lacks (`mesh::route`).
    let ranks = match crate::access_gate::route_ranks_via(host.as_ref(), access_cache, idev, advertised) {
        Ok(r) => r,
        Err(crate::access_gate::StoreBusy) => return L3AnnounceOutcome::Busy,
    };
    L3AnnounceOutcome::Proceed {
        acceptance: accept_advertised(advertised, &ranks, connected, kernel_routes),
        advertised: advertised.to_vec(),
    }
}

/// The name whose device record, pinned certificate and provisional
/// identity an overlay announce on this link may touch: the petname the link
/// PROVED, and nothing for a link that proved none. Pure.
#[cfg(feature = "mesh")]
pub(crate) fn anchor_name(link: Option<&crate::conn::Link>) -> Option<String> {
    link.and_then(|l| l.verified_name.clone())
}

/// An announce that verified on link `pid`'s own channel binding and was
/// refused ONLY for its sequence (another link of the same device carried a
/// newer one first) is still this link's proof of the key. When the key is
/// admitted on another link, the binding is recorded: which link carries the
/// device's route is `link_manager::route_link`'s answer, not which announce
/// won (mesh-matrix fleet_mixed, step 10). The sequence is not moved, so no
/// route content (subnets) rolls back.
#[cfg(feature = "mesh")]
pub(in crate::recv::dispatch) fn record_binding_of_admitted_key(
    l3_verified: &mut HashMap<String, [u8; 32]>,
    pid: &str,
    ann: &Announce,
    cb: &[u8],
) -> bool {
    let admitted = l3_verified.iter().any(|(p, k)| p != pid && *k == ann.pubkey);
    record_verified_announce_if(l3_verified, pid, ann, cb, admitted)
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
        let src = tunlion_source_scan::source!("control_fleet.rs");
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

/// The name a verified fleet sibling is filed and listed under, and whether
/// its claimed display name may stand in. An enrolled key goes by the name the
/// owner signed for it, never a name the peer claims; a key the snapshot shows
/// not enrolled keeps its record name, or its claimed one; with no current
/// snapshot nothing is claimed this hello (the next hello names it). Pure.
/// What becomes of a verified sibling's named record. One decision for the
/// hello and for every later look (`retry_owed_sibling_records`): the record
/// is written when the device has none and the owner's signed name for it is
/// readable (or the store shows the key is no member it named: then the
/// claimed name); while the published snapshot is stale the record is owed,
/// never skipped. The hello path used to decide only once: a hello handled in
/// the instant an access-store write made the snapshot stale wrote nothing,
/// and nothing looked again (fleet-automesh gateM3 on b7dc224b7: "bravo not
/// indexed in charlie/devices.json", the hello admitted while "2 object(s)
/// applied" was being written). Pure.
#[cfg(feature = "fleet")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SiblingRecord {
    /// Write it under this name.
    Write(String),
    /// The snapshot is stale: owed until it is readable.
    WhenNamed,
    /// A record holds the key, or the store gives no name to write.
    Recorded,
}

#[cfg(feature = "fleet")]
pub(crate) fn sibling_record_decision(
    snapshot_fresh: bool,
    proven_name: Option<String>,
    may_claim: bool,
    unrecorded: bool,
    claimed: &str,
) -> SiblingRecord {
    if !unrecorded {
        return SiblingRecord::Recorded;
    }
    if !snapshot_fresh {
        return SiblingRecord::WhenNamed;
    }
    match proven_name {
        Some(name) => SiblingRecord::Write(name),
        None if may_claim => SiblingRecord::Write(claimed.to_string()),
        None => SiblingRecord::Recorded,
    }
}

/// A sibling admitted whose record is owed (`SiblingRecord::WhenNamed`).
#[cfg(feature = "fleet")]
#[derive(Clone)]
pub(crate) struct OwedRecord {
    pub(crate) pid: String,
    pub(crate) claimed: String,
    pub(crate) cert: identity::DeviceCert,
}

/// The one writer of a sibling's named record (its index entry: no pair
/// secret, an empty ceiling). Refuses a name another device's record holds;
/// the write runs off the loop and binds the link when it lands
/// (`StoreDone::FleetIndexed`). Returns the hello outcome to log.
#[cfg(feature = "fleet")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_sibling_record(
    store: &Arc<dyn crate::recv::ports::RecvStore>,
    store_lane: &StoreLane,
    fleet_indexing: &mut HashSet<[u8; 32]>,
    conn: &Conn,
    log: &dyn LogSink,
    pid: &str,
    device_pub: [u8; 32],
    shown: &str,
    cert: identity::DeviceCert,
) -> String {
    let fhello_outcome;

    // Transplant refusal: compare the SANITIZED
    // name -- the store keys on the sanitized
    // form, so "laptop " or control-char variants
    // must match "laptop" here, not slip past to
    // land on it in the write below. Bounded to
    // the same length the other network-supplied
    // strings get: the name is peer-controlled, and
    // an unbounded one would be a log/record flood.
    let taken = claimed_name_taken(store.as_ref(), shown, Some(&device_pub));
    let name_taken = taken.is_some();
    let shown: String = taken.unwrap_or_else(|| bounded_claim(store.as_ref(), shown));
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
        log.critical(&name_taken_line(&shown));
    } else {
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
        if fleet_indexing.insert(device_pub) {
            let store = store.clone();
            let generation = conn
                .link(pid)
                .map(|l| l.generation)
                .unwrap_or_default();
            let (pid, device_pub, shown) =
                (pid.to_string(), device_pub, shown.clone());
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
    fhello_outcome
}

pub(crate) fn sibling_name(
    given: Option<&std::collections::BTreeMap<[u8; 32], String>>,
    key: &[u8; 32],
    record: Option<String>,
) -> (Option<String>, bool) {
    match given {
        Some(names) => match names.get(key) {
            Some(signed) => (Some(signed.clone()), false),
            None => (record, true),
        },
        None => (record, false),
    }
}

#[cfg(all(test, feature = "fleet"))]
mod sibling_record_tests {
    use super::{sibling_record_decision, SiblingRecord};

    /// The hello came while the owner's signed names were unreadable (an
    /// access-store write in flight): the record is owed, not skipped, and
    /// the same decision writes it once the snapshot is readable. Before,
    /// the hello decided once and wrote nothing (gateM3 on b7dc224b7).
    #[test]
    fn a_stale_snapshot_owes_the_record_instead_of_skipping_it() {
        assert_eq!(sibling_record_decision(false, None, false, true, "bravo"), SiblingRecord::WhenNamed);
        assert_eq!(sibling_record_decision(true, Some("bravo".into()), false, true, "x"), SiblingRecord::Write("bravo".into()));
    }

    /// Whichever comes first, the outcome is the same: a signed name is
    /// written under that name, a key the store names no member of under its
    /// claim, a held record is left as it is.
    #[test]
    fn the_record_depends_on_the_facts_not_their_order() {
        assert_eq!(sibling_record_decision(true, None, true, true, "laptop"), SiblingRecord::Write("laptop".into()));
        assert_eq!(sibling_record_decision(true, None, false, true, "laptop"), SiblingRecord::Recorded);
        assert_eq!(sibling_record_decision(true, Some("bravo".into()), false, false, "x"), SiblingRecord::Recorded);
        assert_eq!(sibling_record_decision(false, None, false, false, "x"), SiblingRecord::Recorded, "held: nothing owed");
    }

    /// One writer: the fleet-index write is in `write_sibling_record` only,
    /// and the record is decided only by `sibling_record_decision`, from the
    /// hello and from the owed-record pass.
    #[test]
    fn the_sibling_record_has_one_writer_and_one_decision() {
        let src = tunlion_source_scan::source!("control_fleet.rs");
        let prod = &src[..src.find("mod sibling_record_tests").expect("the tests")];
        assert_eq!(prod.matches("store_lane.write(\"fleet index\"").count(), 1, "one index write");
        let writer = prod.find("pub(crate) fn write_sibling_record(").expect("the writer");
        let write_at = prod.find("store_lane.write(\"fleet index\"").unwrap();
        let next_fn = prod[writer + 10..].find("\npub(crate) fn ").map(|n| writer + 10 + n).unwrap_or(prod.len());
        assert!(write_at > writer && write_at < next_fn, "the index write is outside write_sibling_record");
        assert_eq!(prod.matches("sibling_record_decision(").count(), 3, "decided at the hello and the owed pass only (plus its definition)");
        assert_eq!(prod.matches("write_sibling_record(").count(), 3, "written from the hello and the owed pass only (plus its definition)");
    }
}

#[cfg(test)]
mod sibling_name_tests {
    use super::sibling_name;

    /// warm-hold-idle: a re-keyed device the owner enrolled as boxb was filed
    /// and listed under the name it claimed (user@boxb-host). The signed name
    /// wins over a record name and over any claim; a stale snapshot claims
    /// nothing.
    #[test]
    fn an_enrolled_key_goes_by_its_signed_name_never_its_claimed_one() {
        let (k, other) = ([1u8; 32], [2u8; 32]);
        let names: std::collections::BTreeMap<[u8; 32], String> = [(k, "boxb".to_string())].into();
        assert_eq!(sibling_name(Some(&names), &k, None), (Some("boxb".into()), false));
        assert_eq!(sibling_name(Some(&names), &k, Some("user@boxb-host".into())), (Some("boxb".into()), false));
        assert_eq!(sibling_name(Some(&names), &other, Some("laptop".into())), (Some("laptop".into()), true));
        assert_eq!(sibling_name(Some(&names), &other, None), (None, true));
        assert_eq!(sibling_name(None, &k, None), (None, false), "no snapshot: claim nothing");
    }
}

/// A peer-claimed name as the store keys it: sanitized, and bounded to the
/// same length the other network-supplied strings get (the name is
/// peer-controlled, and an unbounded one would be a log/record flood).
fn bounded_claim(store: &dyn crate::recv::ports::RecvStore, claimed: &str) -> String {
    store.sanitize_device_name(claimed).chars().take(64).collect()
}

/// The trace verdict of a refused fleet hello, for every refusal of one.
fn refused_verdict(log: &dyn LogSink, fleet_trace: Option<&std::path::Path>, fhello_ctx: &str, why: &str, device_pub: &[u8; 32]) {
    let dev = hex::encode(device_pub);
    fleet_hello_note(log, fleet_trace, &format!("fhello-verdict {fhello_ctx} outcome=refused why={why} dev={dev}"));
}

/// The one refusal verdict for a verified fleet hello: the trace verdict and
/// the fleet step carry the same reason, so every refusal reaches a gate's
/// evidence and an operator's log alike.
#[allow(clippy::too_many_arguments)]
fn refuse_hello(
    log: &dyn LogSink,
    daemon: bool,
    fleet_trace: Option<&std::path::Path>,
    conn: &Conn,
    pid: &str,
    fhello_ctx: &str,
    why: &str,
    device_pub: &[u8; 32],
    hello_cb: &str,
) {
    refused_verdict(log, fleet_trace, fhello_ctx, why, device_pub);
    let dev = hex::encode(device_pub);
    fleet_step(
        log,
        daemon,
        fleet_trace,
        conn,
        pid,
        "refused",
        why,
        hello_cb,
        &dev[..16],
    );
}

/// The claimed name, as the store keys it, when an EXISTING record of
/// another device holds it: a hello is never indexed under it (the transplant
/// refusal). The claimant's own record is not another device's: a removed or
/// frozen device coming back under its own name squats on nothing. The one
/// rule, for an admitted hello and for a refused key's.
fn claimed_name_taken(store: &dyn crate::recv::ports::RecvStore, claimed: &str, claimant: Option<&[u8; 32]>) -> Option<String> {
    let shown = bounded_claim(store, claimed);
    store
        .devices_records()
        .iter()
        .any(|d| {
            crate::recv::store::record_label(d) == Some(shown.as_str())
                && (claimant.is_none() || crate::recv::store::record_key(d).as_ref() != claimant)
        })
        .then_some(shown)
}

/// Say each refusal of a cut or revoked key once (`Conn::refuse_key`): the
/// fleet step naming the key, and the transplant refusal when the name it
/// claimed is another record's. The one place either is said for a refused
/// key, whichever step refused it, and said even when its link is gone.
pub(in crate::recv::dispatch) fn say_key_refusals(
    log: &dyn LogSink,
    daemon: bool,
    fleet_trace: Option<&std::path::Path>,
    conn: &mut Conn,
    store: &dyn crate::recv::ports::RecvStore,
) {
    for refusal in std::mem::take(&mut conn.key_refusals) {
        if let Some(shown) = refusal.claimed.as_deref().and_then(|c| claimed_name_taken(store, c, refusal.key.as_ref())) {
            log.critical(&name_taken_line(&shown));
        }
        let dev = refusal.key.map_or_else(|| "none".to_string(), |k| hex::encode(k)[..16].to_string());
        fleet_step(log, daemon, fleet_trace, conn, &refusal.pid, "refused", "device-revoked", "none", &dev);
    }
}

/// The transplant refusal: a REFUSAL, not chatter (a peer tried to take over
/// another device's identity), with a STABLE TOKEN first so gates and log
/// pipelines match on structure rather than on prose.
fn name_taken_line(shown: &str) -> String {
    format!("l2: refuse reason=name-taken claimed='{shown}' existing='{shown}' (this is not the device paired under that name)")
}
