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
                ref store_lane,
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
        // The check is on the loop and writes nothing. The
        // provisional identity record (a tmp write, an fsync and
        // a rename) and the first-identity pin are durable
        // writes: off the loop, in order (StoreLane). The link is
        // marked proven, and a held ChannelReady released, only
        // when the write is done (the store-lane stretch).
        // A link-bound (0x03) proof signs this link's DTLS fingerprints.
        let fps = conn.proof_fps(&pid).await;
        let link_fps = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
        if let Some(cert) =
            ports.identity.verify_identity_expose(&conn, &pid, &v, &identity_nonces, link_fps)
        {
            let nonce = identity_nonces.get(&pid).map(|(n, _, _)| *n);
            let petname = conn.link(&pid).map(|l| l.name.clone()).unwrap_or_default();
            exposing.insert(pid.clone());
            let (identity, pid) = (ports.identity.clone(), pid.clone());
            // A link-bound proof holds only on these fingerprints.
            let proven_fps = if v["binding_type"].as_u64() == Some(0x03) { fps.clone() } else { None };
            store_lane.write(move || {
                let record = identity.record_exposed_identity(&pid, &petname, &cert);
                StoreDone::IdentityExposed { pid, nonce, cert, petname, record, fps: proven_fps }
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

    /// `Some("wg-key")`.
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
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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
        store_lane.write(move || {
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
        if let Some(dk) = self.peer_device_key(&pid) {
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

