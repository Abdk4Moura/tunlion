//! Identity control messages: challenges, exposes, certificates, keys.

use super::*;

impl RecvLoop<'_> {
    /// `Some("identity-unavailable")`.
    pub(in crate::recv::dispatch) async fn on_identity_unavailable(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref mut conn,
            ref mut st,
            ref tx,
            run: RunArgs {
                yes,
                daemon,
                ..
            },
            claim: CodeClaim {
                recv_code_path,
                ref mut identity_nonces,
                ref mut recv_pake_done,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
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
                // The answer settles the challenge: release a ChannelReady
                // held for it (a direct link holds it until Proven or the
                // deadline). Dropping the hold without releasing it left the
                // link with no ChannelReady at all, so nothing that runs on
                // it (the fleet hello, the overlay announce) ever started.
                if let Some(held_t) = settle_proven_hold(&st.pending_proven, &st.ready_withheld, &pid) {
                    let _ = tx.send(Ev::sourced_channel_ready(pid.clone(), held_t));
                }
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

    /// `Some("identity-nonce-challenge")`.
    pub(in crate::recv::dispatch) async fn on_identity_nonce_challenge(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref mut ports,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        // #30: shared responder (also used by send_cmd) proves
        // device-key possession so the challenger upgrades us to Proven.
        // A challenge that cannot be answered because the link has no
        // transport is a DROP, and it used to be silent: the challenger
        // then times out while we look idle, which is exactly the
        // asymmetry that made an unprovable link invisible.
        match conn.transport_of(&pid) {
            Some(t) => {
                let fps = conn.proof_fps(&pid).await;
                ports.identity.respond_to_identity_challenge(&t, &v, fps).await
            }
            None => log.say(&format!(
                "l2: identity challenge received for {pid} but that link has no transport; not answered"
            )),
        }
    }

    /// `Some("identity-expose")`.
    pub(in crate::recv::dispatch) async fn on_identity_expose(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<Step> {
        let RecvLoop {
            ref log,
            ref mut ports,
            ref mut conn,
            claim: CodeClaim {
                ref mut identity_nonces,
                ..
            },
            fleet: FleetLinks {
                ref mut exposing,
                ..
            },
            reads: StoreReads {
                ref priority_lane,
                ref access_cache,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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
        // The check is on the loop and writes nothing. A verified proof
        // marks the link proven here at once (fail-closed principal, held
        // work still held): routing by the proven key no longer waits on
        // the durable write. The provisional identity record (a tmp write,
        // an fsync and a rename) follows off the loop, in order, on the
        // priority lane; when it lands the principal is confirmed and held
        // work released, and when it fails the link is un-proven again
        // (see store_done's IdentityExposed).
        // A link-bound (0x03) proof signs this link's DTLS fingerprints.
        // Another version's proof: no proof of ours can come from it. A
        // one-shot receive ends with this as a refusal (prelude).
        if let Some(why) = crate::recv::identity::proof_version_mismatch(&v) {
            if identity_nonces.contains_key(&pid) && !conn.version_refusals.iter().any(|(p, _, _)| *p == pid) {
                let shown = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_else(|| pid.clone());
                log.say(&format!("  {shown}: {why}"));
                conn.version_refusals.push((pid.clone(), shown, why));
            }
            return Ok(Step::Proceed);
        }
        let fps = conn.proof_fps(&pid).await;
        let link_fps = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
        if let Some(cert) =
            ports.identity.verify_identity_expose(&conn, &pid, &v, &identity_nonces, link_fps)
        {
            let nonce = identity_nonces.get(&pid).map(|(n, _, _)| *n);
            exposing.insert(pid.clone());
            // A link-bound proof holds only on these fingerprints.
            let proven_fps = if v["binding_type"].as_u64() == Some(0x03) { fps.clone() } else { None };
            // Proven on the loop now, unless the device is cut (then
            // nothing is released or routed for it, as before). The prior
            // identity rides along so a failed durable write un-proves
            // exactly.
            let prior = conn
                .link(&pid)
                .map(crate::recv::identity::PriorIdentity::capture)
                .unwrap_or_else(crate::recv::identity::PriorIdentity::none);
            if !access_cache.is_peer_cut(&cert.device_pub) {
                if let Some(l) = conn.link_mut(&pid) {
                    crate::recv::identity::mark_link_proven_provisional(l, &cert, proven_fps.clone());
                }
            }
            let (identity, pid) = (ports.identity.clone(), pid.clone());
            priority_lane.write("identity proof", move || {
                let record = identity.record_exposed_identity(&pid, &cert);
                StoreDone::IdentityExposed { pid, nonce, cert, record, fps: proven_fps, prior }
            });
        }
        Ok(Step::Proceed)
    }

    /// `Some("worker-ports")`.
    pub(in crate::recv::dispatch) fn on_worker_ports(
        &mut self,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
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

    /// `Some("wg-key")`: an offer, handled by the responder (the end whose
    /// overlay address is higher). Installs the key of the connection the
    /// offer names, only if that is this end's current connection and the
    /// offer is newer than the last one installed, then answers.
    pub(in crate::recv::dispatch) async fn on_wg_key(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            mesh: MeshState {
                ref l3,
                ref mut wg,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let enabled = host
            .settings_get_str("wireguard")
            .map(|x| x == "on" || x == "true")
            .unwrap_or(false);
        if !enabled || !ports.daemon.wg_usable() {
            return;
        }
        // The one gate: only a direct QUIC link can derive the key.
        let Some((qc, underlay)) = conn.transport_of(&pid).and_then(|t| crate::wg_exchange::wg_link(&*t)) else {
            log.debug("  wg: offer ignored (the link is not direct QUIC)");
            return;
        };
        let Some(l3) = l3.as_ref() else { return };
        let (Some(peer), Some(ours)) = (l3.peer_overlay_of(&pid).await, l3.my_addr().map(std::net::IpAddr::V6)) else {
            log.debug("  wg: offer ignored (no overlay address yet)");
            return;
        };
        if !crate::wg_exchange::initiator(peer, ours) {
            log.debug("  wg: offer ignored (this end initiates with that peer)");
            return;
        }
        let Some(offer) = crate::wg_exchange::Message::parse(&v) else {
            log.debug("  wg: malformed offer ignored");
            return;
        };
        if filament_transport::direct::wg_psk::link_id(&qc).ok() != Some(offer.link) {
            log.debug("  wg: offer ignored (it names another connection)");
            return;
        }
        if !wg.offer_is_newer(peer, &offer.pubkey, offer.seq) {
            return;
        }
        let (our_pub, our_port) = match ports.daemon.wg_local_offer() {
            Ok(v) => v,
            Err(e) => {
                log.debug(&format!("  wg: no local interface ({e})"));
                return;
            }
        };
        let Some(our_key) = crate::wg_exchange::key_bytes(&our_pub) else { return };
        let psk = match filament_transport::direct::wg_psk::WgPsk::export(&qc, &our_key, &offer.key) {
            Ok(k) => k,
            Err(e) => {
                log.debug(&format!("  wg: {e}"));
                return;
            }
        };
        // The endpoint is the address this QUIC connection is pinned to: the
        // peer's post-hole-punch address, not anything it claimed. WireGuard's
        // own UDP goes there; its frames never ride tunlion's transport.
        if let Err(e) = ports
            .daemon
            .wg_adopt_peer(&offer.pubkey, &peer.to_string(), &ours.to_string(), 1380, underlay.ip(), offer.port, &psk)
            .await
        {
            log.debug(&format!("  wg: could not adopt peer ({e})"));
            return;
        }
        wg.offer_installed(peer, &offer.pubkey, offer.seq);
        if let Some(t) = conn.transport_of(&pid) {
            let _ = t
                .send_control(&crate::wg_exchange::message("wg-key-ack", &our_pub, our_port, offer.seq, &offer.link))
                .await;
        }
        log.debug(&format!(
            "  wg: answered {} (seq {})",
            conn.link(&pid).map(|l| l.shown()).unwrap_or_default(),
            offer.seq
        ));
    }

    /// `Some("wg-key-ack")`: the answer to our offer, handled by the
    /// initiator. Installs the key of the connection the answered offer was
    /// made on (kept with the offer), only if newer than what is installed.
    pub(in crate::recv::dispatch) async fn on_wg_key_ack(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            mesh: MeshState {
                ref l3,
                ref mut wg,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let enabled = host
            .settings_get_str("wireguard")
            .map(|x| x == "on" || x == "true")
            .unwrap_or(false);
        if !enabled || !ports.daemon.wg_usable() {
            return;
        }
        let Some(l3) = l3.as_ref() else { return };
        let (Some(peer), Some(ours)) = (l3.peer_overlay_of(&pid).await, l3.my_addr().map(std::net::IpAddr::V6)) else {
            return;
        };
        if !crate::wg_exchange::initiator(ours, peer) {
            log.debug("  wg: answer ignored (that peer initiates)");
            return;
        }
        let Some(ack) = crate::wg_exchange::Message::parse(&v) else {
            log.debug("  wg: malformed answer ignored");
            return;
        };
        // The connection the answered offer was made on: never this end's
        // current one, which may have moved on since.
        let Some(qc) = wg.answer(peer, ack.seq, ack.link) else {
            log.debug(&format!("  wg: stale answer ignored (seq {})", ack.seq));
            return;
        };
        let (our_pub, _) = match ports.daemon.wg_local_offer() {
            Ok(v) => v,
            Err(e) => {
                log.debug(&format!("  wg: no local interface ({e})"));
                return;
            }
        };
        let Some(our_key) = crate::wg_exchange::key_bytes(&our_pub) else { return };
        let psk = match filament_transport::direct::wg_psk::WgPsk::export(&qc, &our_key, &ack.key) {
            Ok(k) => k,
            Err(e) => {
                log.debug(&format!("  wg: {e}"));
                return;
            }
        };
        let underlay = qc.remote_address().ip().to_canonical();
        match ports
            .daemon
            .wg_adopt_peer(&ack.pubkey, &peer.to_string(), &ours.to_string(), 1380, underlay, ack.port, &psk)
            .await
        {
            Ok(()) => {
                wg.answered(peer, ack.seq, ack.link);
                log.debug(&format!(
                    "  wg: key installed for {} (seq {})",
                    conn.link(&pid).map(|l| l.shown()).unwrap_or_default(),
                    ack.seq
                ));
            }
            Err(e) => log.debug(&format!("  wg: could not adopt peer ({e})")),
        }
    }

    /// `Some("identity-cert-renew-request")`.
    pub(in crate::recv::dispatch) async fn on_identity_cert_renew_request(
        &mut self,
        pid: String,
    ) {
        let RecvLoop {
            ref log,
            ref mut ports,
            ref mut conn,
            fleet: FleetLinks {
                ref mut cert_renewing,
                ..
            },
            reads: StoreReads {
                ref store_lane,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // OWNER SIDE. Only a requester proven on this link: the
        // certificate is re-signed for the key the link proved.
        if let Some(link) = conn.link(&pid) {
            let proven = (crate::identity::gate_binding(link) == cap::BindingStrength::Proven)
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
                        store_lane.write("cert renewal", move || StoreDone::CertRenewed {
                            outcome: identity.renew_device_cert(&device_pub),
                            pid,
                            device_pub,
                        });
                    }
                }
            }
        }
    }

    /// `Some("identity-cert-renew-ack")`.
    pub(in crate::recv::dispatch) fn on_identity_cert_renew_ack(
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
        // REQUESTING SIDE. Adopting writes this device's
        // certificate record (a durable write): off the loop, in
        // order (StoreLane). Nothing on the loop waits for it.
        let (identity, v) = (ports.identity.clone(), v.clone());
        store_lane.write("cert adopt", move || {
            identity.adopt_renewed_cert(&v);
            StoreDone::CertAdopted
        });
    }

    /// `Some("identity-cert-renew-error")`.
    pub(in crate::recv::dispatch) fn on_identity_cert_renew_error(&mut self) {
        let RecvLoop {
            ref log,
            ..
        } = *self;
        // Deliberately quiet and deliberately not fatal. A refusal
        // may mean "removed", but it may equally mean the peer we
        // asked is not a primary. Falling out at expiry is the
        // correct failure direction either way, so we simply keep
        // the certificate we have and ask again on the next link.
        log.debug("  peer declined to renew our certificate");
    }

    /// `Some("identity-auth-key-enroll-request")`.
    pub(in crate::recv::dispatch) async fn on_identity_auth_key_enroll_request(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref mut ports,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        ports
            .identity
            .respond_to_auth_key_enroll_request(&mut *conn, pid.clone(), v.clone())
            .await;
    }

    /// `Some("identity-auth-key-enroll-response")`.
    pub(in crate::recv::dispatch) async fn on_identity_auth_key_enroll_response(
        &mut self,
        pid: String,
        v: Value,
    ) {
        {
            let RecvLoop {
                ref mut ports,
                ref mut conn,
                ..
            } = *self;
            let conn = &mut **conn;
            // Daemon receives the enrollment response with possession proofs.
            // Must have a pending challenge nonce for this peer.
            ports
                .identity
                .handle_auth_key_enroll_response(&mut *conn, pid.clone(), v.clone())
                .await;
        }
        if let Some(dk) = self.cut_key(&pid) {
            if self.enforce_peer_not_cut(&pid, &dk).await {
                return;
            }
        }
        let RecvLoop {
            ref host,
            ref ports,
            ref mut sess,
            ref mut devices,
            ..
        } = *self;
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
}

