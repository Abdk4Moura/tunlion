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
                let fps = match conn.link(&pid).and_then(|l| l.peer.clone()) {
                    Some(p) => p.fingerprints().await,
                    None => None,
                };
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
        let fps = match conn.link(&pid) {
            Some(l) => match &l.peer {
                Some(p) => p.fingerprints().await,
                None => None,
            },
            None => None,
        };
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

    /// `Some("identity-nonce-challenge")`.
    #[cfg(feature = "mesh")]
    pub(in crate::recv::dispatch) async fn on_identity_nonce_challenge_overlay(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref host,
            ref mut ports,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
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

    /// `Some("identity-expose")`.
    #[cfg(feature = "mesh")]
    pub(in crate::recv::dispatch) async fn on_identity_expose_overlay(
        &mut self,
        pid: String,
        v: Value,
    ) -> Result<()> {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            run: RunArgs {
                daemon,
                ..
            },
            claim: CodeClaim {
                ref mut identity_nonces,
                ..
            },
            reads: StoreReads {
                ref access_cache,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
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
                                                                if super::control_links::check_peer_cut(access_cache, &cert.device_pub) {
                                                                    super::control_links::drop_cut_link_on_bind(conn, &pid, log.as_ref());
                                                                    identity_nonces.remove(&pid);
                                                                    return Ok(());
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
        Ok(())
    }
}
