//! Pairing control messages: keep, proof and intro.

use super::*;

impl RecvLoop<'_> {
    /// `Some("pair-keep")`.
    pub(in crate::recv::dispatch) async fn on_pair_keep(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref mut ports,
            ref mut conn,
            run: RunArgs {
                ref remember,
                ..
            },
            claim: CodeClaim {
                recv_code_path,
                ref mut recv_pake_done,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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
            // The sender's device key, proven on this link by a proof bound
            // to it (the challenge at the code ceremony's confirm): what the
            // remember introduces. Without one nothing is remembered.
            // The certificate is the one that proof recorded (its key is
            // the link-bound one), so the remembered record is keyed by
            // what the ceremony proved and nothing later.
            let current = conn.proof_fps(&pid).await;
            let proven = ports.identity.load_provisional_identity(&format!("peer-{pid}"));
            let link_cert = conn.link(&pid).and_then(|l| {
                crate::recv::remember::link_bound_cert(
                    l,
                    current.as_ref(),
                    proven,
                    crate::access_store::now_utc_secs(),
                )
            });
            let kept = match (&remember, ceremony_peer) {
                (Some(name), true) => match crate::recv::remember::remember_received(
                    ports.store.as_ref(),
                    &conn.host.config_dir(),
                    name,
                    &sec,
                    link_cert.as_ref(),
                    crate::access_store::now_utc_secs(),
                ) {
                    Ok((stored, done)) => {
                        ports
                            .env
                            .remember_stored
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                        log.say(&format!(
                            "remembered this device as '{stored}', future sends auto-accept after proof"
                        ));
                        if matches!(done, crate::access_gate::Introduced::Kept(_)) {
                            log.say("  it was already paired with this device; that pairing and what it allows are kept as they are");
                        }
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

    /// `Some("pair-proof")`.
    pub(in crate::recv::dispatch) async fn on_pair_proof(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut st,
            ref mut devices,
            claim: CodeClaim {
                ref mut identity_nonces,
                ..
            },
            revoke: Revocation {
                ref mut revocation_sweep_now,
                ref mut revoked_secrets,
                ref mut unrecognized_pids,
                ..
            },
            reads: StoreReads {
                ref access_cache,
                ..
            },
            #[cfg(feature = "mesh")]
            mesh: MeshState { ref l3, .. },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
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
                mac_eq(
                    &proof_for(s, &peer_uid, &peer_uid, &conn.my_uid, &my_fp, &their_fp),
                    mac,
                )
            })
        };
        // Answer the prover with our own proof unless this link already has:
        // one answer per transport epoch, whatever the binding state. A binding
        // that arrived between channel-ready and this proof therefore cannot
        // strand a sender, and two honest peers cannot ping-pong.
        let epoch = conn.transport_epoch(&pid);
        let should_answer = should_answer_pair_proof(
            conn.link(&pid)
                .is_some_and(|l| epoch.is_some() && l.pair_proof_answered_epoch == epoch),
        );
        let ok = if let Some((n, secret)) = hit {
            let view = conn.store_view();
            if let Some(l) = conn.link_mut(&pid) {
                crate::identity::admit_pair_proof(l, n, secret, view.as_deref());
            }
            // An overlay entry made before this proof is named by its key; it
            // takes the proved name now.
            #[cfg(feature = "mesh")]
            if let Some(l3) = l3.as_ref() {
                if l3.rename_peer(&pid, &sanitize_host(n)).await {
                    l3.refresh_names().await;
                }
            }
            if let Some(dk) = conn.link(&pid).and_then(|l| l.identity_device_pub) {
                if super::control_links::check_peer_cut(access_cache, &dk) {
                    super::control_links::drop_cut_link_on_bind(conn, &pid, log.as_ref());
                    return Ok(Step::NextPass);
                }
            }
            // #892: the MAC just checked covers the uid this peer ANNOUNCED
            // (it is bound to the proof, not proven to be the install id):
            // only a holder of `n`'s pair secret could have produced a proof
            // over it. A later dial that carries only that uid (a fleet dial)
            // honours `n`'s flap cooldown. Binding it to a cert-verified
            // identity instead is #900.
            conn.note_proven_uid(&peer_uid, n);
            // Local discovery (spec section 8): ChannelReady sends the lan
            // hello only to a link already proven, which a WebRTC link is
            // not yet; it is proven here. Our own pair-proof went out at
            // ChannelReady, before this, on the same ordered channel, so
            // the peer has verified us by the time it reads the hello.
            if let (Some(svc), Some(t)) = (conn.lan.as_ref(), conn.transport_of(&pid)) {
                let _ = t.send_control(&svc.hello_json()).await;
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
            {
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
            // Answer the prover on this link. A sender that waits for OUR
            // proof before it offers has only our proof to go on, and a
            // receiver that never bound this link at ChannelReady sent none.
            // Only in that case: two peers that both proved proactively must
            // not answer each other forever.
            if should_answer {
                if let Some(l) = conn.link_mut(&pid) {
                    l.pair_proof_answered_epoch = epoch;
                }
                if let Some(t) = conn.transport_of(&pid) {
                    let mac = proof_for(
                        secret.as_str(),
                        &conn.my_uid,
                        &conn.my_uid,
                        &peer_uid,
                        &my_fp,
                        &their_fp,
                    );
                    let _ = t.send_control(&json!({ "type": "pair-proof", "mac": mac })).await;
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
        Ok(Step::Proceed)
    }

    /// `Some("pair-intro")`.
    pub(in crate::recv::dispatch) async fn on_pair_intro(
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
            ref mut devices,
            claim: CodeClaim {
                #[cfg(feature = "mesh")]
                ref mut identity_nonces,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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
}

/// A verified prover is answered at most once per link, which is one transport
/// epoch. The decision deliberately does not consult when the link was bound.
fn should_answer_pair_proof(already_answered: bool) -> bool {
    !already_answered
}

#[cfg(test)]
mod answer_tests {
    use super::should_answer_pair_proof;

    #[test]
    fn a_binding_that_arrives_after_readiness_still_gets_an_answer() {
        // The interleaving that used to strand a legitimate send: the link was
        // unbound at channel-ready (so it sent no proactive proof) and bound
        // just before the peer's proof arrived. The answer rule ignores the
        // binding entirely, so the answer still goes out.
        assert!(should_answer_pair_proof(false));
    }

    #[test]
    fn a_link_answers_at_most_once() {
        assert!(!should_answer_pair_proof(true));
    }
}
