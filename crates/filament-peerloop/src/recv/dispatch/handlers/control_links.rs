//! Link-level control messages: local discovery, path moves, reachability, presence.

use super::*;

impl RecvLoop<'_> {
    /// `Some(tunlion_lan::record::HELLO_TYPE)`.
    pub(in crate::recv::dispatch) fn on_lan_hello(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut conn,
            reads: StoreReads {
                ref store_lane,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // A sibling (no pair record) is proven by its fleet-hello on this
        // link; a paired device must still hold its record when the write runs.
        let who = conn
            .link(&pid)
            .and_then(|l| crate::lan_glue::hello_identity(l).map(|n| (n.to_string(), !l.trusted, crate::access_gate::peer_device_key(l))));
        match (conn.lan.clone(), who) {
            (Some(svc), Some((name, sibling, key))) => {
                // Answer a sibling once per link: our own hello may have
                // reached it before it had proven us, and been dropped.
                if sibling && conn.lan_hello_answered.insert(pid.clone()) {
                    if let Some(t) = conn.transport_of(&pid) {
                        let hello = svc.hello_json();
                        tokio::spawn(async move {
                            let _ = t.send_control(&hello).await;
                        });
                    }
                }
                let (host, v, pid) = (host.clone(), v.clone(), pid.clone());
                store_lane.write("lan-hello learn", move || {
                    // Rechecked when the write runs: a record revoked since
                    // the hello arrived is not stored to.
                    // By the key the link holds: a record's label can change,
                    // and a record whose key no link has proven is no pairing.
                    let paired = key.is_some_and(|k| {
                        !host.pairing_revoked(&k) && (sibling || host.pairing_for_key(&k).is_some())
                    });
                    let learned = paired && svc.learn(&name, &v);
                    StoreDone::LanLearned { pid, name, paired, learned }
                });
            }
            _ => log.debug(&crate::liveness::lan_hello_ignored_line(&pid)),
        }
    }

    /// `Some("path-promote" | "path-promoted" | "path-declined" | "path-stay")`.
    pub(in crate::recv::dispatch) async fn on_path_message(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        let _ = conn.on_promote_control(&pid, &v).await;
    }


    /// `Some("brb")`.
    pub(in crate::recv::dispatch) fn on_brb(
        &mut self,
        pid: String,
        v: Value,
    ) {
        let RecvLoop {
            ref log,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        // C21: the peer announces a benign absence (mobile file
        // picker suspends the tab). Hold the line that long.
        let ttl = v["ttl"].as_u64().unwrap_or(120).min(300);
        conn.rejoin.away =
            Some((pid.clone(), Instant::now() + Duration::from_secs(ttl)));
        let n = conn.link_presence(&pid, Presence::Away);
        log.say(&conn.roster(
            &pid,
            "●",
            Tone::Warn,
            "away, choosing a file · holding the line",
            &n,
        ));
    }

    /// `Some("back")`.
    pub(in crate::recv::dispatch) fn on_back(
        &mut self,
        pid: String,
    ) {
        let RecvLoop {
            ref log,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        let was_away = conn.is_away(&pid);
        conn.note_alive(&pid);
        if was_away {
            let n = conn.link_presence(&pid, Presence::Ready);
            log.say(&conn.roster(&pid, log.glyph_ok(), Tone::Ok, "back", &n));
        }
    }

    /// `Some("state")`.
    pub(in crate::recv::dispatch) fn on_state(
        &mut self,
        pid: String,
    ) {
        let RecvLoop {
            ref log,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        let was_away = conn.is_away(&pid);
        conn.note_alive(&pid);
        if was_away {
            let n = conn.link_presence(&pid, Presence::Ready);
            log.say(&conn.roster(&pid, log.glyph_ok(), Tone::Ok, "back", &n));
        }
    }

    /// The device key the peer on `pid` authenticated: the one rule
    /// (`access_gate::peer_device_key`) every decision, gossip and placement
    /// uses. A cut check reads [`Self::cut_key`] instead.
    pub(in crate::recv::dispatch) fn peer_device_key(&self, pid: &str) -> Option<[u8; 32]> {
        self.conn.link(pid).and_then(crate::access_gate::peer_device_key)
    }

    /// A cut key `pid`'s link names in any way ([`cut_check_keys`]), or
    /// `None`. Cut checks read this wide set: a link that merely carries a
    /// cut device's key is dropped, whether or not it authenticated it.
    pub(in crate::recv::dispatch) fn cut_key(&self, pid: &str) -> Option<[u8; 32]> {
        #[cfg(feature = "mesh")]
        let verified = self.mesh.l3_verified.get(pid).copied();
        #[cfg(not(feature = "mesh"))]
        let verified = None;
        cut_check_keys(self.conn.link(pid), verified)
            .into_iter()
            .find(|k| self.reads.access_cache.is_peer_cut(k))
    }

    /// The key access-object gossip with `pid` is scoped by
    /// ([`gossip_peer_key`]).
    pub(in crate::recv::dispatch) fn gossip_peer_key(&self, pid: &str) -> Option<[u8; 32]> {
        #[cfg(feature = "mesh")]
        let verified = self.mesh.l3_verified.get(pid).copied();
        #[cfg(not(feature = "mesh"))]
        let verified = None;
        gossip_peer_key(self.conn.link(pid), verified)
    }

    pub(in crate::recv::dispatch) fn connected_device_peers(&self) -> Vec<(String, [u8; 32])> {
        let mut out = Vec::new();
        for (pid, l) in &self.conn.links {
            if !l.transport.as_ref().is_some_and(|t| t.is_alive()) {
                continue;
            }
            if let Some(dk) = self.gossip_peer_key(pid) {
                out.push((pid.clone(), dk));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Queue a gossip fingerprint exchange with `pid` off the event loop.
    pub(in crate::recv::dispatch) fn queue_gossip_hello(&self, pid: &str, peer_key: [u8; 32]) {
        queue_gossip_hello_with(
            &self.host,
            &self.reads.store_lane,
            &self.reads.access_cache,
            pid,
            peer_key,
        );
    }

    /// Joiner side: this store is rootless; ask `pid` for the mesh, off the
    /// loop, only when `pid` is the inviter this device recorded at its
    /// own-device join. Sent only on a gossip message from `pid`, so it is
    /// rate-limited with gossip.
    fn ask_own_bundle(&self, pid: String, peer_key: [u8; 32]) {
        let config_dir = self.host.config_dir();
        if crate::own_enrol::recorded_inviter(&config_dir).map(|i| i.device) != Some(peer_key) {
            return;
        }
        let cache = self.reads.access_cache.clone();
        self.reads.store_lane.write("own-bundle ask", move || {
            let rootless = cache
                .with_store(&config_dir, |ps| Ok(crate::own_enrol::is_rootless(ps)))
                .unwrap_or(false);
            let messages = if rootless {
                vec![(pid, crate::own_enrol::ask(&peer_key, std::time::Instant::now()))]
            } else {
                Vec::new()
            };
            StoreDone::GossipOutbound { messages }
        });
    }

    /// Owner side: answer a rootless device's ask with the mesh's core
    /// objects, only when that device is owner-enrolled here.
    pub(in crate::recv::dispatch) fn on_own_ask(&mut self, pid: String, v: Value) {
        let Some(peer_key) = self.gossip_peer_key(&pid) else {
            return;
        };
        if !allow_gossip_rate(&mut self.reads.gossip_rate, &pid) {
            return;
        }
        let config_dir = self.host.config_dir();
        if config_dir.as_os_str().is_empty()
            || !crate::access_store::PersistentAccessStore::exists(&config_dir)
        {
            return;
        }
        let self_key = self.host.device_pubkey_bytes();
        let cache = self.reads.access_cache.clone();
        let log = self.log.clone();
        self.reads.store_lane.write("own-bundle answer", move || {
            let reply = cache.with_store(&config_dir, |ps| {
                let now = crate::access_store::now_utc_secs();
                Ok(crate::own_enrol::bundle_for(ps, self_key.as_ref(), &peer_key, &v, now))
            });
            let messages = match reply {
                Ok(Ok(b)) => vec![(pid, b)],
                Ok(Err(crate::own_enrol::NoBundle::TooLarge(len))) => {
                    log.say(&crate::own_enrol::too_large_line(len));
                    Vec::new()
                }
                Ok(Err(crate::own_enrol::NoBundle::NotMember)) => {
                    log.debug(&format!("own-device bundle: {pid} is not owner-enrolled here"));
                    Vec::new()
                }
                Err(e) => {
                    log.debug(&format!("own-device bundle for {pid}: {e}"));
                    Vec::new()
                }
            };
            StoreDone::GossipOutbound { messages }
        });
    }

    /// Joiner side: adopt the mesh `pid` sent, under the checks in
    /// [`crate::own_enrol::adopt`], then start ordinary gossip with it.
    pub(in crate::recv::dispatch) fn on_own_bundle(&mut self, pid: String, v: Value) {
        let Some(link) = self.conn.link(&pid) else {
            return;
        };
        let Some(sender) = self.gossip_peer_key(&pid) else {
            return;
        };
        // The fleet key the link proved the sender's certificate under; only
        // a verified fleet sibling has one.
        let sender_fleet_user = link.fleet_admitted().then_some(link.identity_user_pub).flatten();
        // The ask stays open until a bundle answering it is adopted: a refused
        // (or forged) bundle does not use up the real answer.
        let answers_ask = crate::own_enrol::answers_ask(&sender, &v, std::time::Instant::now());
        let config_dir = self.host.config_dir();
        let Some(self_key) = self.host.device_pubkey_bytes() else {
            return;
        };
        if config_dir.as_os_str().is_empty()
            || crate::access_store::PersistentAccessStore::exists(&config_dir)
        {
            return;
        }
        let cache = self.reads.access_cache.clone();
        let log = self.log.clone();
        self.reads.store_lane.write("own-bundle adopt", move || {
            // Read who this device is under the identity lock, the lock a new
            // owner key is created under, and adopt while holding it: a key
            // made after the bundle arrived is seen, and none can appear
            // between the check and the write.
            let devices = crate::recv::store::DeviceStore::open(&config_dir);
            let res = devices.with_identity_lock(|devices| {
                let inviter = crate::own_enrol::recorded_inviter(&config_dir);
                // "Holds an owner key" means a DIFFERENT owner's: the loaded
                // key compared with the inviter's fleet user. A phone
                // restored from this owner's phrase holds exactly that key
                // and adopts; a phone holding some other owner's key (for
                // example a random implicit-identity key) does not, even
                // when a later join wrote it a certificate from this owner.
                let loaded_pub = crate::owner_authority::owner_pub(devices.root());
                let owner_here = match (loaded_pub, inviter) {
                    (Some(p), Some(inv)) => p != inv.fleet_user,
                    (Some(_), None) => true,
                    (None, _) => false,
                };
                let adoption = crate::own_enrol::Adoption {
                    owner_here,
                    inviter,
                    own_fleet_user: devices.local_device_cert(Some(&self_key), "").map(|c| c.user_pub),
                    sender,
                    sender_fleet_user,
                    answers_ask,
                };
                cache.with_store(&config_dir, |ps| {
                    let now = crate::access_store::now_utc_secs();
                    crate::own_enrol::adopt(ps, &self_key, &adoption, &v, now)?;
                    crate::own_enrol::close_ask(&sender);
                    Ok(crate::access_store::build_gossip_fingerprints(
                        ps,
                        Some(self_key),
                        &[(pid.clone(), sender)],
                        now,
                    ))
                })
            });
            let messages = match res {
                Ok(m) => {
                    log.say("  this device now holds its mesh's access objects");
                    m
                }
                Err(e) => {
                    log.debug(&format!("own-device bundle from {pid} refused: {e}"));
                    Vec::new()
                }
            };
            StoreDone::GossipOutbound { messages }
        });
    }

    /// Handle an incoming access-object anti-entropy gossip message off the loop.
    pub(in crate::recv::dispatch) fn on_object_gossip(&mut self, pid: String, v: Value) {
        if let Some(line) = crate::access_store::gossip_trace_line("recv", &pid, &v) {
            self.log.debug(&line);
        }
        let Some(peer_key) = self.gossip_peer_key(&pid) else {
            return;
        };
        let Some(mut msg) = crate::access_store::GossipMsg::from_json(&v) else {
            return;
        };
        // The peer spoke: a fingerprint sent to it before is worth sending again.
        self.reads.gossip_sent_fp.remove(&pid);
        let mut rate_exempt_candidate: Option<Vec<u8>> = None;
        let cache = self.reads.access_cache.clone();
        let new_state = gossip_carries_new_state(&msg, &mut self.reads.gossip_last_fp, &pid, |objects| {
            cache.carries_unheld(objects)
        });
        if !allow_gossip_rate(&mut self.reads.gossip_rate, &pid)
            && !new_state
            && !take_gossip_reply(&mut self.reads.gossip_owed, &pid)
        {
            let Some(candidate) = self
                .reads
                .access_cache
                .unheld_privileged_safety_candidate(&msg)
            else {
                self.log.debug(&format!("access gossip: rate-limited {pid}"));
                return;
            };
            if !allow_safety_probe_rate(&mut self.reads.safety_probe_rate, &pid) {
                self.log
                    .debug(&format!("access gossip: safety probe rate-limited {pid}"));
                return;
            }
            msg = crate::access_store::GossipMsg::Objects {
                root: msg.root(),
                objects: vec![candidate.clone()],
            };
            rate_exempt_candidate = Some(candidate);
        }
        let config_dir = self.host.config_dir();
        if config_dir.as_os_str().is_empty() {
            return;
        }
        if !crate::access_store::PersistentAccessStore::exists(&config_dir) {
            // A store an invitation join left rootless cannot read a mesh's
            // gossip: ask the sender for the mesh (crate::own_enrol).
            if crate::access_store::PersistentAccessStore::has_files(&config_dir) {
                self.ask_own_bundle(pid, peer_key);
            }
            return;
        }
        let self_key = self.host.device_pubkey_bytes();
        let connected = self.connected_device_peers();
        let log = self.log.clone();
        let cache = self.reads.access_cache.clone();
        self.reads.store_lane.write("access gossip apply", move || {
            let res = cache.with_store(&config_dir, |ps| {
                let now = crate::access_store::now_utc_secs();
                if let Some(ref candidate_raw) = rate_exempt_candidate {
                    let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
                    if !crate::access_store::verify_unheld_privileged_safety_on_lane(
                        candidate_raw,
                        ps.store(),
                        self_key.as_ref(),
                        ps.local_state(),
                        now,
                        &verifier,
                    ) {
                        return Ok(StoreDone::GossipOutbound { messages: Vec::new() });
                    }
                }
                let live: std::collections::BTreeMap<[u8; 32], u64> =
                    connected.iter().map(|(_, key)| (*key, now)).collect();
                let (step, audit, _) =
                    ps.apply_gossip_with_live_seen(self_key.as_ref(), &peer_key, msg, &live, now)?;
                if ps.last_truncated_bytes() > 0 {
                    log.say(&format!(
                        "access store: trimmed {} trailing bytes in {}",
                        ps.last_truncated_bytes(),
                        ps.dir().display()
                    ));
                }
                let inserted = step.inserted.len();
                let changed_decisions = crate::access_store::any_changes_decisions(ps.store(), &step.inserted);
                // A redemption this gossip brought is enrolled here at once
                // when this is an owner device (the key carried the consent).
                let enrolled_here = if changed_decisions {
                    let enrolled = crate::authkey_access::enrol_owned_devices_here(&config_dir, ps, self_key.as_ref(), now);
                    for dk in &enrolled {
                        log.say(&crate::authkey_access::owned_enrol_line(&dk));
                    }
                    !enrolled.is_empty()
                } else {
                    false
                };
                let covers = step.peer_covers;
                let outgoing = step.outgoing.into_iter().map(|m| m.to_json()).collect();
                let newly_cut_devices = if inserted > 0 {
                    let cuts = crate::access_store::all_cut_devices(
                        ps.store(),
                        self_key.as_ref(),
                        ps.local_state(),
                        now,
                    );
                    let privs = crate::access_store::privileged_signers(
                        ps.store(),
                        self_key.as_ref(),
                        ps.local_state(),
                        now,
                    );
                    let held = crate::access_store::held_hashes_from_store(ps.store());
                    cache.publish_mesh(ps.store(), self_key.as_ref(), ps.local_state(), now);
                    cache.set_snapshots_for_rev(
                        crate::access_store::CutSnapshot::Active(
                            cuts.iter().copied().collect(),
                        ),
                        privs,
                        held,
                        ps.revision(),
                        now,
                    );
                    cuts
                } else {
                    Vec::new()
                };
                let propagate_to = if inserted > 0 {
                    let others = gossip_propagation_peers(
                        connected,
                        if enrolled_here { "" } else { &pid },
                        &newly_cut_devices,
                        changed_decisions,
                    );
                    crate::access_store::build_gossip_fingerprints(&ps, self_key, &others, now)
                } else {
                    Vec::new()
                };
                // The store on disk now holds what this message carried: the
                // line a gate waits on (cli/tests/lib/access.sh
                // access_store_reached) instead of polling the store.
                if inserted > 0 {
                    log.note(&format!("access store: {inserted} object(s) applied from {pid}"));
                }
                let tamper_alert = match audit {
                    Some(crate::access_store::HistoryAudit::Tampered { seq, kind }) => Some((
                        crate::access_store::device_id(&peer_key),
                        kind.to_string(),
                        seq,
                    )),
                    _ => None,
                };
                Ok(StoreDone::GossipApplied {
                    pid: pid.clone(),
                    outgoing,
                    inserted,
                    changed_decisions,
                    newly_cut_devices,
                    tamper_alert,
                    propagate_to,
                    covers,
                })
            });
            match res {
                Ok(done) => done,
                Err(e) => {
                    cache.set_cut_snapshot(crate::access_store::CutSnapshot::FailClosed);
                    log.debug(&format!("access gossip failed: {e}"));
                    StoreDone::GossipOutbound { messages: Vec::new() }
                }
            }
        });
    }

    pub(in crate::recv::dispatch) async fn enforce_peer_not_cut(
        &mut self,
        pid: &str,
        peer_key: &[u8; 32],
    ) -> bool {
        if !self.reads.access_cache.is_peer_cut(peer_key) {
            return false;
        }
        drop_cut_link_on_bind(self.conn, pid, &self.reads.access_cache, self.log.as_ref());
        #[cfg(feature = "pty-server")]
        crate::recv::servers::shell::retire_link(
            &self.ports,
            pid,
            &mut self.l2_muxes,
            &mut self.pty_bindings,
        )
        .await;
        #[cfg(not(feature = "pty-server"))]
        self.l2_muxes.remove(pid);
        self.fleet.fleet_pending.remove(pid);
        self.fleet.fleet_verified.remove(pid);
        self.fleet.fleet_standing.forget(pid);
        self.fleet.fleet_deferred_offers.retain(|(p, _, _)| p != pid);
        self.sync_tasks
            .cancel_sync_for_pid(pid, self.log.as_ref())
            .await;
        #[cfg(feature = "mesh")]
        {
            self.mesh.l3_seen.remove(pid);
            self.mesh.l3_verified.remove(pid);
            if let Some(l3) = self.mesh.l3.as_ref() {
                l3.remove_by_pid(pid).await;
            }
        }
        true
    }

    /// Handle an incoming `authkey-redeem-hello` off the event loop.
    pub(in crate::recv::dispatch) fn on_authkey_hello(&mut self, pid: String, v: Value) {
        if !allow_authkey_rate(&mut self.reads.authkey_rate, &pid) {
            return;
        }
        let config_dir = self.host.config_dir();
        if config_dir.as_os_str().is_empty()
            || !crate::access_store::PersistentAccessStore::exists(&config_dir)
        {
            return;
        }
        let Some(self_key) = self.host.device_pubkey_bytes() else {
            return;
        };
        let transport = self.conn.transport_of(&pid);
        let cache = self.reads.access_cache.clone();
        let admitter = self.reads.authkey_admitter.clone();
        self.reads.store_lane.write("auth-key hello", move || {
            let now = crate::access_store::now_utc_secs();
            let reply = match cache.with_store(&config_dir, |ps| {
                let mut state = admitter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                Ok(state.handle_hello(ps, &self_key, &pid, &v, now))
            }) {
                Ok(msg) => msg,
                Err(_) => json!({
                    "type": crate::authkey_access::AUTHKEY_DENY_TYPE,
                    "reason": "access store unavailable",
                }),
            };
            StoreDone::AuthKeyHandled {
                pid,
                reply,
                transport,
                gossip_messages: Vec::new(),
                newly_cut_devices: Vec::new(),
                authkey_channels: None,
            }
        });
    }

    /// Handle an incoming `authkey-redeem-proof` off the event loop, signing and
    /// storing `Object::Redeem` on success and returning the objects snapshot.
    pub(in crate::recv::dispatch) fn on_authkey_proof(&mut self, pid: String, v: Value) {
        if !allow_authkey_rate(&mut self.reads.authkey_rate, &pid) {
            return;
        }
        let config_dir = self.host.config_dir();
        if config_dir.as_os_str().is_empty()
            || !crate::access_store::PersistentAccessStore::exists(&config_dir)
        {
            return;
        }
        let Some(self_key) = self.host.device_pubkey_bytes() else {
            return;
        };
        let host = self.host.clone();
        let transport = self.conn.transport_of(&pid);
        let connected = self.connected_device_peers();
        let cache = self.reads.access_cache.clone();
        let log = self.log.clone();
        let admitter = self.reads.authkey_admitter.clone();
        self.reads.store_lane.write("auth-key proof", move || {
            let now = crate::access_store::now_utc_secs();
            let mut gossip_messages = Vec::new();
            let mut newly_cut_devices = Vec::new();
            let mut authkey_channels = None;
            let reply = match cache.with_store(&config_dir, |ps| {
                let mut state = admitter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let reply = state.handle_proof(
                    ps,
                    &self_key,
                    &pid,
                    &v,
                    |m| host.device_sign_bytes(m).map(|s| s.to_vec()).unwrap_or_default(),
                    now,
                );
                if reply.get("type").and_then(|x| x.as_str())
                    == Some(crate::authkey_access::AUTHKEY_ACK_TYPE)
                {
                    // An owned key's device is enrolled the moment its
                    // redemption is recorded here, not on the next tick: every
                    // member then counts it as the owner's at once.
                    for dk in crate::authkey_access::enrol_owned_devices_here(&config_dir, ps, Some(&self_key), now) {
                        log.say(&crate::authkey_access::owned_enrol_line(&dk));
                    }
                    let cuts = crate::access_store::all_cut_devices(
                        ps.store(),
                        Some(&self_key),
                        ps.local_state(),
                        now,
                    );
                    cache.set_cut_snapshot(crate::access_store::CutSnapshot::Active(
                        cuts.iter().copied().collect(),
                    ));
                    // The member just admitted is vouched for at once.
                    cache.publish_mesh(ps.store(), Some(&self_key), ps.local_state(), now);
                    newly_cut_devices = cuts;
                    let live: Vec<(String, [u8; 32])> = connected
                        .into_iter()
                        .filter(|(_, k)| !newly_cut_devices.contains(k))
                        .collect();
                    gossip_messages = crate::access_store::build_gossip_fingerprints(
                        ps,
                        Some(self_key),
                        &live,
                        now,
                    );
                    authkey_channels = Some(
                        crate::authkey_access::active_authkey_channels(
                            ps.store(),
                            Some(&self_key),
                            ps.local_state(),
                            now,
                        )
                        .into_iter()
                        .collect(),
                    );
                }
                Ok(reply)
            }) {
                Ok(msg) => msg,
                Err(_) => json!({
                    "type": crate::authkey_access::AUTHKEY_DENY_TYPE,
                    "reason": "access store unavailable",
                }),
            };
            StoreDone::AuthKeyHandled {
                pid,
                reply,
                transport,
                gossip_messages,
                newly_cut_devices,
                authkey_channels,
            }
        });
    }

    /// A signed `authkey-depart` from an ephemeral key-joined device leaving
    /// (`tunlion down`). Only the device itself may say it left: the signature
    /// must be by the key this link proved. An owner-enrolled member that is
    /// not cut records the departure at its own time.
    pub(in crate::recv::dispatch) fn on_authkey_depart(&mut self, pid: String, v: Value) {
        if !allow_authkey_rate(&mut self.reads.authkey_rate, &pid) {
            return;
        }
        let Some((device, _)) = crate::authkey_access::verify_depart_msg(&v) else {
            return;
        };
        if self.peer_device_key(&pid) != Some(device) {
            return;
        }
        let config_dir = self.host.config_dir();
        if config_dir.as_os_str().is_empty()
            || !crate::access_store::PersistentAccessStore::exists(&config_dir)
        {
            return;
        }
        let Some(self_key) = self.host.device_pubkey_bytes() else {
            return;
        };
        if crate::self_guard::refuse_claim_about(Some(&self_key), &device, "depart request", &pid) {
            return;
        }
        let host = self.host.clone();
        let log = self.log.clone();
        let connected = self.connected_device_peers();
        let cache = self.reads.access_cache.clone();
        self.reads.store_lane.write("auth-key depart", move || {
            let raw_now = crate::access_store::now_utc_secs();
            let mut gossip_messages = Vec::new();
            let mut newly_cut_devices = Vec::new();
            let _ = cache.with_store(&config_dir, |ps| {
                // One clock: the effective one. The device is heard now (this
                // link just proved its key), so an earlier record by this
                // member no longer stands and its own word is recorded.
                let now =
                    crate::access_store::effective_now(raw_now, ps.store(), Some(&self_key), ps.local_state());
                if !crate::authkey_access::should_record_departure(
                    ps.store(),
                    &self_key,
                    ps.local_state(),
                    &device,
                    now,
                    raw_now,
                ) {
                    return Ok(());
                }
                let signed = tunlion_objects::Signed::sign(
                    tunlion_objects::Object::Left { device, at: now },
                    tunlion_objects::PublicKey::ed25519(self_key),
                    |m| host.device_sign_bytes(m).map(|s| s.to_vec()).unwrap_or_default(),
                );
                let _ = ps.insert_signed(&signed)?;
                log.say(&format!(
                    "ephemeral device {} left (it said so); departure recorded by this device {}",
                    &crate::access_store::device_id(&device)[..16],
                    &crate::access_store::device_id(&self_key)[..16],
                ));
                let cuts = crate::access_store::all_cut_devices(
                    ps.store(),
                    Some(&self_key),
                    ps.local_state(),
                    now,
                );
                cache.set_cut_snapshot(crate::access_store::CutSnapshot::Active(
                    cuts.iter().copied().collect(),
                ));
                // The departed device is no longer vouched for.
                cache.publish_mesh(ps.store(), Some(&self_key), ps.local_state(), now);
                newly_cut_devices = cuts;
                let live: Vec<(String, [u8; 32])> = connected
                    .into_iter()
                    .filter(|(_, k)| !newly_cut_devices.contains(k) && *k != device)
                    .collect();
                gossip_messages = crate::access_store::build_gossip_fingerprints(
                    ps,
                    Some(self_key),
                    &live,
                    now,
                );
                Ok(())
            });
            StoreDone::AuthKeyDeparted {
                device,
                gossip_messages,
                newly_cut_devices,
            }
        });
    }

    /// Append a metadata-only entry to this device's hash-chained history off the loop.
    pub(in crate::recv::dispatch) fn record_access_history(
        &self,
        subject: [u8; 32],
        verb: &'static str,
        outcome: &'static str,
    ) {
        record_access_history_with(
            &self.host,
            &self.reads.store_lane,
            &self.reads.access_cache,
            &self.log,
            self.connected_device_peers(),
            subject,
            verb,
            outcome,
        );
    }
}

pub(in crate::recv::dispatch) fn drop_cut_link_on_bind(
    conn: &mut Conn,
    pid: &str,
    access: &crate::access_store::SharedAccessStore,
    log: &dyn LogSink,
) {
    // The refusal tells the device WHY: the signed objects that cut it ride
    // with it (`cert_revoked_frame`), the same as at the moment of the cut.
    let cut = conn
        .link(pid)
        .and_then(|l| crate::access_gate::link_named_keys(l).find(|k| access.is_peer_cut(k)));
    let f = crate::access_store::cert_revoked_frame(access, cut.as_ref());
    let shown = conn.link(pid).map(|l| l.shown().to_string()).unwrap_or_else(|| pid.to_string());
    if conn.drop_link_after_refusal(pid, f) {
        conn.cut_senders.push((pid.to_string(), shown));
    }
    log.say(&format!(
        "closed the link to '{pid}': frozen or removed in access store (device revoked)"
    ));
}

pub(in crate::recv::dispatch) fn check_peer_cut(
    access_cache: &crate::access_store::SharedAccessStore,
    peer_key: &[u8; 32],
) -> bool {
    access_cache.is_peer_cut(peer_key)
}

/// The live peers offered a store change that arrived from `source`.
/// Decision-neutral audit records keep the small anti-entropy fanout; a
/// membership decision must reach every live peer from this event rather than
/// wait for the ten-second periodic round.
pub(in crate::recv::dispatch) fn gossip_propagation_peers(
    connected: Vec<(String, [u8; 32])>,
    source: &str,
    cut: &[[u8; 32]],
    changed_decisions: bool,
) -> Vec<(String, [u8; 32])> {
    let eligible = connected
        .into_iter()
        .filter(|(pid, key)| pid != source && !cut.contains(key));
    if changed_decisions {
        eligible.collect()
    } else {
        eligible.take(2).collect()
    }
}

/// Whether a gossip message carries state this peer has not sent before: a
/// fingerprint that differs from the last one this link sent (a change, or a
/// member confirming one), or objects this store does not hold yet. Such a
/// message is never held behind the gossip rate limit: a new owner-signed
/// change's first push goes at once, and the limit applies only to repeated
/// gossip of unchanged state. Records the fingerprint. `unheld` says whether
/// an objects message carries anything not held here.
pub(in crate::recv::dispatch) fn gossip_carries_new_state(
    msg: &crate::access_store::GossipMsg,
    last_fp: &mut HashMap<String, tunlion_objects::Hash>,
    pid: &str,
    unheld: impl FnOnce(&[Vec<u8>]) -> bool,
) -> bool {
    use crate::access_store::GossipMsg;
    match msg {
        GossipMsg::Fingerprint { fp, .. } => last_fp.insert(pid.to_string(), *fp) != Some(*fp),
        GossipMsg::Objects { objects, .. } => unheld(objects),
        _ => false,
    }
}

/// Whether to send `msg` to `pid`: a fingerprint this end already sent the
/// link, unasked for, since the peer last said anything is not sent again
/// (two store changes, or a change and an answered apply, pushed the same
/// fingerprint twice and spent the peer's rate limit on repeats). Anything
/// else goes, and is recorded. `heard_from` clears a link's entry. Pure.
pub(in crate::recv::dispatch) fn gossip_worth_sending(
    sent_fp: &mut HashMap<String, tunlion_objects::Hash>,
    pid: &str,
    msg: &Value,
) -> bool {
    match crate::access_store::GossipMsg::from_json(msg) {
        Some(crate::access_store::GossipMsg::Fingerprint { fp, want_fp: false, .. }) => {
            sent_fp.insert(pid.to_string(), fp) != Some(fp)
        }
        _ => true,
    }
}

/// Most replies a link can be owed: a bound on what an exchange this end
/// opened lets the peer send past the rate limit.
const GOSSIP_OWED_MAX: u32 = 64;

/// This end sent `pid` a gossip message: the peer is owed one reply. Pure.
pub(in crate::recv::dispatch) fn note_gossip_sent(owed: &mut HashMap<String, u32>, pid: &str) {
    let n = owed.entry(pid.to_string()).or_insert(0);
    *n = n.saturating_add(1).min(GOSSIP_OWED_MAX);
}

/// Whether a message from `pid` answers one this end sent it (and counts it
/// answered). The rate limit is for unsolicited repeats: a reply to an
/// exchange this end opened is never dropped by it, or the exchange stalls
/// until the periodic round (a member's admission waited 10 s at the owner's
/// other devices). One reply per message sent, so nothing is amplified. Pure.
pub(in crate::recv::dispatch) fn take_gossip_reply(owed: &mut HashMap<String, u32>, pid: &str) -> bool {
    match owed.get_mut(pid) {
        Some(n) if *n > 0 => {
            *n -= 1;
            true
        }
        _ => false,
    }
}

pub(in crate::recv::dispatch) fn allow_gossip_rate(
    map: &mut HashMap<String, (Instant, u32)>,
    pid: &str,
) -> bool {
    const WINDOW: Duration = Duration::from_secs(10);
    const MAX_PER_WINDOW: u32 = 16;
    allow_window_rate(map, pid, WINDOW, MAX_PER_WINDOW)
}

/// Auth-key messages (hello, proof, departure) per link: each costs an
/// engine pass on the store lane.
pub(in crate::recv::dispatch) fn allow_authkey_rate(
    map: &mut HashMap<String, (Instant, u32)>,
    pid: &str,
) -> bool {
    const WINDOW: Duration = Duration::from_secs(10);
    const MAX_PER_WINDOW: u32 = 4;
    allow_window_rate(map, pid, WINDOW, MAX_PER_WINDOW)
}

pub(in crate::recv::dispatch) fn allow_safety_probe_rate(
    map: &mut HashMap<String, (Instant, u32)>,
    pid: &str,
) -> bool {
    const WINDOW: Duration = Duration::from_secs(10);
    const MAX_PER_WINDOW: u32 = 4;
    allow_window_rate(map, pid, WINDOW, MAX_PER_WINDOW)
}

fn allow_window_rate(
    map: &mut HashMap<String, (Instant, u32)>,
    pid: &str,
    window: Duration,
    max_per_window: u32,
) -> bool {
    let now = Instant::now();
    let entry = map.entry(pid.to_string()).or_insert((now, 0));
    if now.duration_since(entry.0) >= window {
        *entry = (now, 1);
        return true;
    }
    if entry.1 >= max_per_window {
        return false;
    }
    entry.1 += 1;
    true
}

pub(in crate::recv::dispatch) fn allow_rate_limited(
    map: &mut HashMap<[u8; 32], Instant>,
    peer_key: &[u8; 32],
    window: Duration,
) -> bool {
    let now = Instant::now();
    if map.len() > 4096 {
        map.retain(|_, last| now.duration_since(*last) < Duration::from_secs(60));
    }
    if map
        .get(peer_key)
        .is_some_and(|last| now.duration_since(*last) < window)
    {
        return false;
    }
    map.insert(*peer_key, now);
    true
}

pub(in crate::recv::dispatch) fn queue_gossip_hello_with(
    host: &Arc<dyn HostServices>,
    store_lane: &StoreLane,
    access_cache: &crate::access_store::SharedAccessStore,
    pid: &str,
    peer_key: [u8; 32],
) {
    let config_dir = host.config_dir();
    if config_dir.as_os_str().is_empty()
        || !crate::access_store::PersistentAccessStore::exists(&config_dir)
    {
        return;
    }
    let self_key = host.device_pubkey_bytes();
    let pid = pid.to_string();
    let cache = access_cache.clone();
    store_lane.write("access gossip hello", move || {
        let messages = cache
            .with_store(&config_dir, |ps| {
                Ok(crate::access_store::build_gossip_fingerprints(
                    ps,
                    self_key,
                    &[(pid.clone(), peer_key)],
                    crate::access_store::now_utc_secs(),
                ))
            })
            .unwrap_or_default();
        StoreDone::GossipOutbound { messages }
    });
}

#[allow(clippy::too_many_arguments)]
pub(in crate::recv::dispatch) fn record_access_history_with(
    host: &Arc<dyn HostServices>,
    store_lane: &StoreLane,
    access_cache: &crate::access_store::SharedAccessStore,
    log: &Arc<dyn LogSink>,
    connected: Vec<(String, [u8; 32])>,
    subject: [u8; 32],
    verb: &'static str,
    outcome: &'static str,
) {
    let config_dir = host.config_dir();
    if config_dir.as_os_str().is_empty()
        || !crate::access_store::PersistentAccessStore::exists(&config_dir)
    {
        return;
    }
    let Some(self_key) = host.device_pubkey_bytes() else {
        return;
    };
    let host = host.clone();
    let cache = access_cache.clone();
    let log = log.clone();
    store_lane.write("access history record", move || {
        let messages = match cache.with_store(&config_dir, |ps| {
            let now = crate::access_store::now_utc_secs();
            let mut sign_err: Option<String> = None;
            let res = ps.append_history(&self_key, now, subject, verb, outcome, |m| {
                match host.device_sign_bytes(m) {
                    Ok(sig) => sig.to_vec(),
                    Err(e) => {
                        sign_err = Some(e);
                        Vec::new()
                    }
                }
            });
            if let Some(err) = sign_err {
                anyhow::bail!("device signing failed: {err}");
            }
            if res?.is_none() {
                return Ok(Vec::new());
            }
            // A record that changes no decision rides the periodic gossip
            // tick (`object_gossip`); only a change of decisions is offered
            // at once.
            if !crate::access_store::changes_decisions(tunlion_objects::Kind::History) {
                return Ok(Vec::new());
            }
            let owner_peers: Vec<(String, [u8; 32])> = connected
                .into_iter()
                .filter(|(_, k)| {
                    crate::access_store::is_owner_enrolled(
                        ps.store(),
                        Some(&self_key),
                        ps.local_state(),
                        k,
                        now,
                    )
                })
                .take(2)
                .collect();
            Ok(crate::access_store::build_gossip_fingerprints(
                ps,
                Some(self_key),
                &owner_peers,
                now,
            ))
        }) {
            Ok(msgs) => msgs,
            Err(e) => {
                log.debug(&format!("access history failed: {e}"));
                Vec::new()
            }
        };
        StoreDone::Recorded { kind: tunlion_objects::Kind::History, messages }
    });
}

/// The key access-object gossip with a link is scoped by: the key the link
/// authenticated ([`crate::access_gate::peer_device_key`], the access
/// decisions' own reading, so a proof counts only while it holds on this
/// link and a record's key only on its trusted, named link), else the key
/// its L3 announce verified. Pure.
pub(crate) fn gossip_peer_key(link: Option<&crate::conn::Link>, l3_verified_pub: Option<[u8; 32]>) -> Option<[u8; 32]> {
    resolve_peer_device_key(link.and_then(crate::access_gate::peer_device_key), l3_verified_pub)
}

/// Every key a cut check reads for a link: each key the link names, resolved
/// or not ([`crate::access_gate::link_named_keys`]), and the key its L3
/// announce verified. Wider than any decision's key on purpose. Pure.
pub(crate) fn cut_check_keys(link: Option<&crate::conn::Link>, l3_verified_pub: Option<[u8; 32]>) -> Vec<[u8; 32]> {
    let mut keys: Vec<[u8; 32]> = link.into_iter().flat_map(crate::access_gate::link_named_keys).collect();
    if let Some(k) = l3_verified_pub.filter(|k| !keys.contains(k)) {
        keys.push(k);
    }
    keys
}

pub(crate) fn resolve_peer_device_key(
    identity_pub: Option<[u8; 32]>,
    l3_verified_pub: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    identity_pub.or(l3_verified_pub)
}

#[cfg(test)]
mod audit_record_tests {
    use super::*;

    /// The History record appended for every command the daemon serves is
    /// audit only (`access_store::changes_decisions`): it does not make the
    /// loop rebuild its facts. It did, after every warm exec: a full reread
    /// of the store and the wanted files on the daemon that served it.
    /// This device, with a key it signs with.
    struct SigningHost {
        dir: std::path::PathBuf,
        key: tunlion_owner_proof::phrase::PhraseKey,
    }

    impl HostServices for SigningHost {
        fn settings_get_str(&self, key: &str) -> Option<String> { crate::host::NoHost.settings_get_str(key) }
        fn pairings(&self) -> Vec<crate::recv::store::Pairing> { crate::host::NoHost.pairings() }
        fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool { crate::host::NoHost.is_self_uid(a, b) }
        fn rejoin_unwarned(&self) -> std::time::Duration { crate::host::NoHost.rejoin_unwarned() }
        fn relay_banner(&self) -> String { crate::host::NoHost.relay_banner() }
        fn relay_forbidden(&self) -> bool { crate::host::NoHost.relay_forbidden() }
        fn channel_of(&self, secret: &str) -> String { crate::host::NoHost.channel_of(secret) }
        fn fleet_rv_present(&self) -> bool { false }
        fn config_dir(&self) -> std::path::PathBuf { self.dir.clone() }
        fn device_pubkey_bytes(&self) -> Option<[u8; 32]> { self.key.public_key().device_key() }
        fn device_sign_bytes(&self, msg: &[u8]) -> Result<[u8; 64], String> { Ok(self.key.sign(msg)) }
        fn now_secs(&self) -> u64 { crate::access_store::now_utc_secs() }
    }

    #[tokio::test]
    async fn an_audit_record_does_not_make_the_facts_due() {
        use crate::access_gate::test_store::TestMesh;
        const PEER: [u8; 32] = [0x52; 32];
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
        let key = phrase.signing_key();
        let me = key.public_key().device_key().unwrap();
        let m = TestMesh::new(me, &[PEER]);
        let mut ps = crate::access_store::PersistentAccessStore::open(&m.dir).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
        let objects = ps.store().iter().count();
        drop(ps);
        let host: Arc<dyn HostServices> = Arc::new(SigningHost { dir: m.dir.clone(), key });
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let lane = StoreLane::start(tx);
        let cache = crate::access_store::SharedAccessStore::new();
        let log: Arc<dyn LogSink> = Arc::new(crate::host::NoLog);
        record_access_history_with(&host, &lane, &cache, &log, Vec::new(), PEER, "shell", "allowed");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv()).await.expect("the job finished");
        let done = lane.take_done();
        let after = crate::access_store::PersistentAccessStore::open(&m.dir).unwrap().store().iter().count();
        assert_eq!(after, objects + 1, "a History record was appended");
        assert_eq!(done.len(), 1, "one result");
        assert!(!done[0].marks_facts_due(), "an audit record made the loop's facts due");
    }

    /// Audit records applied from gossip change no decision: what a change
    /// of decisions sets in motion on the loop (a revocation sweep, dialing
    /// new members, the mesh's access refresh) is not set off by them. It
    /// was, by any object inserted: a member's loop spent over its budget on
    /// the History records gossiped to it during warm execs.
    #[tokio::test]
    async fn applied_audit_records_change_no_decision() {
        use crate::access_gate::test_store::TestMesh;
        const PEER: [u8; 32] = [0x53; 32];
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
        let key = phrase.signing_key();
        let me = key.public_key().device_key().unwrap();
        let m = TestMesh::new(me, &[PEER]);
        let grant = m.grant(PEER, tunlion_objects::Verb::Shell);
        let mut ps = crate::access_store::PersistentAccessStore::open(&m.dir).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
        ps.append_history(&me, crate::access_store::now_utc_secs(), PEER, "shell", "allowed", |msg| key.sign(msg).to_vec())
            .unwrap()
            .expect("a history record was appended");
        let history: Vec<tunlion_objects::Hash> = ps
            .store()
            .iter()
            .filter(|(_, s)| s.object.kind() == tunlion_objects::Kind::History)
            .map(|(h, _)| *h)
            .collect();
        assert!(!history.is_empty());
        assert!(!crate::access_store::any_changes_decisions(ps.store(), &history), "an audit record counted as a change of decisions");
        assert!(crate::access_store::any_changes_decisions(ps.store(), &[grant]), "a grant is a change of decisions");
        assert!(crate::access_store::any_changes_decisions(ps.store(), &[history[0], grant]));
    }

    /// Gossip that brought only audit records changed nothing the loop's
    /// facts are drawn from for a decision: it does not make them due. It
    /// did, after every gossip message applied, so each daemon rebuilt its
    /// facts a dozen times per warm exec on a two-CPU runner.
    #[test]
    fn gossip_that_changed_no_decision_does_not_make_the_facts_due() {
        let done = |changed_decisions| StoreDone::GossipApplied {
            pid: "peer".into(),
            outgoing: Vec::new(),
            inserted: 1,
            changed_decisions,
            newly_cut_devices: Vec::new(),
            tamper_alert: None,
            propagate_to: Vec::new(),
            covers: crate::access_store::PeerCovers::default(),
        };
        assert!(!done(false).marks_facts_due(), "audit-only gossip made the facts due");
        assert!(done(true).marks_facts_due(), "a change of decisions makes the facts due");
    }

    /// The record changes no decision (`access_store::changes_decisions`):
    /// it rides the periodic gossip tick and starts no round of its own. A
    /// round per served exec (fingerprints, buckets, hashes, objects on both
    /// ends) held the daemons' loops on a two-CPU runner.
    #[tokio::test]
    async fn an_audit_record_starts_no_gossip_round() {
        use crate::access_gate::test_store::TestMesh;
        const PEER: [u8; 32] = [0x52; 32];
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
        let key = phrase.signing_key();
        let me = key.public_key().device_key().unwrap();
        let m = TestMesh::new(me, &[PEER]);
        let mut ps = crate::access_store::PersistentAccessStore::open(&m.dir).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
        let objects = ps.store().iter().count();
        drop(ps);
        let host: Arc<dyn HostServices> = Arc::new(SigningHost { dir: m.dir.clone(), key });
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let lane = StoreLane::start(tx);
        let cache = crate::access_store::SharedAccessStore::new();
        let log: Arc<dyn LogSink> = Arc::new(crate::host::NoLog);
        record_access_history_with(&host, &lane, &cache, &log, vec![("owner-peer".to_string(), PEER)], PEER, "shell", "allowed");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv()).await.expect("the job finished");
        let done = lane.take_done();
        let after = crate::access_store::PersistentAccessStore::open(&m.dir).unwrap().store().iter().count();
        assert_eq!(after, objects + 1, "a History record was appended");
        assert_eq!(done.len(), 1, "one result");
        let StoreDone::Recorded { messages, .. } = &done[0] else { panic!("not a record") };
        assert!(messages.is_empty(), "an audit record started a gossip round with {} message(s)", messages.len());
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_peer_device_key;

    /// Gossip is scoped by the key the link authenticated: an admitted
    /// sibling's and a live proof's key, never a proof that no longer holds
    /// on this link or a key carried without authentication.
    #[test]
    fn gossip_is_scoped_only_by_an_authenticated_key() {
        use super::gossip_peer_key;
        use crate::shell_gate::link_fixture::link;
        use filament_cap::capability::{BindingStrength, IdentityState};
        let host: std::sync::Arc<dyn crate::host::HostServices> = std::sync::Arc::new(crate::host::NoHost);
        let k = [0x22u8; 32];
        // As a verified fleet-hello leaves it: Proven, with no proof binding.
        let mut sibling = link(host.clone(), Some(k), Some([1; 32]));
        sibling.verified_name = None;
        sibling.principal_kind = filament_cap::capability::PrincipalKind::FleetSibling;
        assert_eq!(gossip_peer_key(Some(&sibling), None), Some(k), "an admitted sibling");

        // A proof made on another transport (an exporter this link does not
        // have) holds nothing here, on an untrusted link or a named one.
        let mut moved = link(host.clone(), Some(k), None);
        moved.verified_name = None;
        moved.identity_proven_fps = Some(("EXPORTER aa".into(), "EXPORTER aa".into()));
        assert_eq!(gossip_peer_key(Some(&moved), None), None, "a proof that no longer holds");
        moved.verified_name = Some("phone".into());
        assert_eq!(gossip_peer_key(Some(&moved), None), None, "named, but not trusted");

        // A key carried without authentication.
        let mut carried = link(host.clone(), Some(k), None);
        carried.identity_binding = BindingStrength::Inferred;
        assert_eq!(gossip_peer_key(Some(&carried), None), None, "inferred on an untrusted link");
        carried.identity_binding = BindingStrength::Proven;
        carried.identity_state = IdentityState::Pending;
        assert_eq!(gossip_peer_key(Some(&carried), None), None, "unresolved");

        // An L3 announce the mesh verified still scopes the link.
        assert_eq!(gossip_peer_key(Some(&carried), Some(k)), Some(k));
        assert_eq!(gossip_peer_key(None, Some(k)), Some(k));
    }

    /// A cut check reads every key a link names, authenticated or not, and
    /// the L3-verified key: a link that only carries a cut device's key is
    /// still caught, where a decision's narrow key sees nothing.
    #[test]
    fn a_cut_check_sees_a_key_the_link_carries_without_authenticating_it() {
        use super::cut_check_keys;
        use crate::shell_gate::link_fixture::link;
        use filament_cap::capability::{BindingStrength, IdentityState};
        let host: std::sync::Arc<dyn crate::host::HostServices> = std::sync::Arc::new(crate::host::NoHost);
        let (k, a, l3) = ([0x22u8; 32], [0x33u8; 32], [0x44u8; 32]);

        // A key carried, unresolved: no key for a decision, the key for a cut check.
        let mut carried = link(host.clone(), Some(k), None);
        carried.identity_binding = BindingStrength::Proven;
        carried.identity_state = IdentityState::Pending;
        assert_eq!(crate::access_gate::peer_device_key(&carried), None);
        assert_eq!(cut_check_keys(Some(&carried), None), vec![k]);

        // A proof that no longer holds on this link.
        let mut moved = link(host.clone(), Some(k), None);
        moved.verified_name = None;
        moved.identity_proven_fps = Some(("EXPORTER aa".into(), "EXPORTER aa".into()));
        assert_eq!(crate::access_gate::peer_device_key(&moved), None);
        assert_eq!(cut_check_keys(Some(&moved), None), vec![k]);

        // An announce on a link that proved a record's name.
        let mut named = link(host.clone(), None, None);
        named.identity_state = IdentityState::Pending;
        named.identity_binding = BindingStrength::None;
        named.verified_name = Some("laptop".into());
        named.announced_device_pub = Some(a);
        assert_eq!(crate::access_gate::peer_device_key(&named), None);
        assert_eq!(cut_check_keys(Some(&named), None), vec![a]);

        // The L3-verified key, with or without a link, once each.
        assert_eq!(cut_check_keys(Some(&named), Some(l3)), vec![a, l3]);
        assert_eq!(cut_check_keys(Some(&named), Some(a)), vec![a]);
        assert_eq!(cut_check_keys(None, Some(l3)), vec![l3]);
    }

    /// Another owner's device kept for the mesh (`RejectedHello::KeepForMesh`)
    /// on a link with no identity of its own: the key its hello proved is
    /// recorded on the link, so the cut and lapse sweeps (which read
    /// `link_named_keys`) close the link once that membership ends.
    #[test]
    fn a_link_kept_for_the_mesh_carries_its_proved_key_for_the_cut_sweep() {
        use super::cut_check_keys;
        use crate::shell_gate::link_fixture::link;
        use filament_cap::capability::{BindingStrength, IdentityState};
        let host: std::sync::Arc<dyn crate::host::HostServices> = std::sync::Arc::new(crate::host::NoHost);
        let proved = [0x55u8; 32];
        let mut kept = link(host, None, None);
        kept.identity_state = IdentityState::Pending;
        kept.identity_binding = BindingStrength::None;
        kept.verified_name = None;
        assert!(crate::access_gate::link_named_keys(&kept).next().is_none(), "no key before the hello");
        // What the kept-for-mesh arm does (`Conn::note_announced_key`).
        kept.announced_device_pub = Some(proved);
        assert_eq!(crate::access_gate::link_named_keys(&kept).collect::<Vec<_>>(), vec![proved]);
        assert_eq!(cut_check_keys(Some(&kept), None), vec![proved], "the sweep sees it");
        assert!(!kept.fleet_admitted(), "and it holds no fleet standing");
    }

    /// Every cut check in the handlers reads the wide set (`cut_key`), never
    /// the decision's narrow key (`peer_device_key`).
    #[test]
    fn every_handler_cut_check_reads_the_wide_key_set() {
        let files = [
            ("control.rs", tunlion_source_scan::source!("control.rs")),
            ("channel_ready.rs", tunlion_source_scan::source!("channel_ready.rs")),
            ("control_identity.rs", tunlion_source_scan::source!("control_identity.rs")),
            ("control_shell.rs", tunlion_source_scan::source!("control_shell.rs")),
            ("control_files.rs", tunlion_source_scan::source!("control_files.rs")),
        ];
        let mut sites = 0;
        for (name, text) in files {
            let narrow = [concat!("peer_device_key(&pid) {\n            if self.enforce_peer", "_not_cut"),
                          concat!("peer_dk.is_some_and(|dk| {\n            super::control_links::check_peer", "_cut")];
            for n in narrow {
                assert!(!text.contains(n), "{name}: a cut check reads the narrow key");
            }
            let wide = text.matches(concat!("self.cut", "_key(&pid)")).count();
            assert!(wide >= 1, "{name}: no cut check reads the wide key set");
            sites += wide;
        }
        assert_eq!(sites, 6, "the six cut checks: control, channel_ready, control_identity, control_shell x2, control_files");
    }

    #[test]
    fn peer_key_comes_from_verified_announce() {
        let member_key = [0x11u8; 32];
        assert_eq!(resolve_peer_device_key(None, None), None);
        assert_eq!(resolve_peer_device_key(Some(member_key), None), Some(member_key));
        assert_eq!(resolve_peer_device_key(None, Some(member_key)), Some(member_key));
    }
}

#[cfg(test)]
mod gossip_limit_tests {
    use super::*;
    use crate::access_store::GossipMsg;

    fn fp(byte: u8, want_fp: bool) -> GossipMsg {
        GossipMsg::Fingerprint { root: [1; 32], fp: [byte; 32], count: 1, history_head: None, want_fp }
    }

    /// An owner change reaches a live member at once: with the link's gossip
    /// budget spent, a fingerprint of NEW state (a change, or its confirming
    /// ask) and objects not held here still pass, while repeated gossip of
    /// unchanged state stays limited.
    #[test]
    fn a_new_change_passes_the_spent_gossip_limit_and_unchanged_state_does_not() {
        let (mut rate, mut last) = (HashMap::new(), HashMap::new());
        let admitted = |rate: &mut HashMap<String, (Instant, u32)>, last: &mut HashMap<String, tunlion_objects::Hash>, m: &GossipMsg, unheld: bool| {
            let new_state = gossip_carries_new_state(m, last, "pid", |_| unheld);
            allow_gossip_rate(rate, "pid") || new_state
        };
        for _ in 0..16 {
            assert!(admitted(&mut rate, &mut last, &fp(1, false), false));
        }
        assert!(!admitted(&mut rate, &mut last, &fp(1, false), false), "unchanged state, budget spent: limited");
        assert!(admitted(&mut rate, &mut last, &fp(2, true), false), "a changed fingerprint (the change's confirming ask) passes at once");
        assert!(!admitted(&mut rate, &mut last, &fp(2, true), false), "the same fingerprint again is unchanged state");
        let objs = GossipMsg::Objects { root: [1; 32], objects: vec![vec![0]] };
        assert!(admitted(&mut rate, &mut last, &objs, true), "objects not held here pass");
        assert!(!admitted(&mut rate, &mut last, &objs, false), "objects all held here are limited");
    }

    /// A newly enrolled device is a membership decision. Every live fleet
    /// neighbor is offered that decision on the store-completion event, so a
    /// LAN fleet does not wait for the ten-second periodic gossip round. The
    /// source and a newly cut peer are the only exclusions; audit-only state
    /// retains the bounded background fanout.
    #[test]
    fn an_enrolment_event_is_offered_to_every_live_fleet_member() {
        let peers: Vec<(String, [u8; 32])> = (0..5u8)
            .map(|n| (format!("p{n}"), [n; 32]))
            .collect();
        let due = gossip_propagation_peers(peers.clone(), "p0", &[], true);
        assert_eq!(
            due.iter().map(|(pid, _)| pid.as_str()).collect::<Vec<_>>(),
            ["p1", "p2", "p3", "p4"],
            "one event pass reaches every eligible member, within the loop's two-second wake bound",
        );
        assert!(due.len() < peers.len(), "fanout is bounded by the fleet's live links");
        assert_eq!(
            gossip_propagation_peers(peers, "p0", &[], false).len(),
            2,
            "decision-neutral audit gossip keeps its bounded fanout",
        );
    }

    /// Drive the real gossip exchange on five verified stores, charging each
    /// control delivery 25 ms of simulated LAN time. Start at a leaf so the
    /// star's relay, not the originating owner, must fan out to three peers.
    #[test]
    fn a_new_enrolment_reaches_five_member_chain_and_star_within_two_seconds() {
        use crate::access_store::{classify_peer_scope, handle_gossip_msg, make_fingerprint_msg, LocalState};
        use tunlion_objects::{Object, Signed};
        const FRAME_MS: u64 = 25;

        for (shape, topology) in [
            ("chain", [&[1][..], &[0, 2], &[1, 3], &[2, 4], &[3]]),
            ("star", [&[1][..], &[0, 2, 3, 4], &[1], &[1], &[1]]),
        ] {
            let keys = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
            let fixture = crate::access_gate::test_store::TestMesh::new(keys[0], &keys[1..]);
            let ps = crate::access_store::PersistentAccessStore::open(&fixture.dir).unwrap();
            let local = LocalState::default();
            let now = crate::access_store::now_utc_secs();
            let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
            let mut stores = std::array::from_fn::<_, 5, _>(|_| ps.store().clone());
            let joiner = [9; 32];
            let signer = fixture.phrase.signing_key();
            let signed = Signed::sign(Object::Enrol { device: joiner, until: None, name: Some("joiner".into()) }, signer.public_key(), |m| signer.sign(m).to_vec());
            stores[0].insert(&signed.encode(), &verifier).unwrap();
            let scope = |store: &tunlion_objects::Store, node: usize, peer: usize| classify_peer_scope(store, Some(&keys[node]), &local, &keys[peer], now);
            let fp = |store: &tunlion_objects::Store, node: usize, peer: usize| make_fingerprint_msg(store, Some(&keys[node]), scope(store, node, peer), now);
            let mut frames = std::collections::VecDeque::from([(FRAME_MS, 0, 1, fp(&stores[0], 0, 1))]);
            let mut arrival = [Some(0), None, None, None, None];
            let held = HashMap::from([("joiner".to_string(), joiner)]);
            while let Some((at, from, to, msg)) = frames.pop_front() {
                if at > 2_000 { break; }
                let incoming_scope = scope(&stores[to], to, from);
                let step = handle_gossip_msg(&mut stores[to], Some(&keys[to]), incoming_scope, msg, &verifier, now);
                frames.extend(step.outgoing.into_iter().map(|m| (at + FRAME_MS, to, from, m)));
                if step.inserted.contains(&signed.hash()) {
                    arrival[to] = Some(at);
                    let cache = crate::access_store::SharedAccessStore::new();
                    cache.set_cut_snapshot(crate::access_store::CutSnapshot::Active(Default::default()));
                    cache.publish_mesh(&stores[to], Some(&keys[to]), &local, now);
                    let (due, _) = crate::recv::fleet::regreet_due(&held, |k| cache.mesh_vouches_now(k), |_| true, |_| true, |_| false);
                    assert_eq!(due, [("joiner".into(), crate::recv::fleet::Regreet::Hello)], "release on the store publication event");
                    let connected = topology[to].iter().map(|&p| (p.to_string(), keys[p])).collect();
                    for (pid, _) in gossip_propagation_peers(connected, &from.to_string(), &[], true) {
                        let peer = pid.parse().unwrap();
                        frames.push_back((at + FRAME_MS, to, peer, fp(&stores[to], to, peer)));
                    }
                }
            }
            eprintln!("{shape} enrolment arrival (simulated ms): {arrival:?}");
            assert!(arrival.iter().all(Option::is_some), "{shape} missed the 2 s bound: {arrival:?}");
        }
    }
}

#[cfg(test)]
mod gossip_owed_tests {
    use super::*;

    /// A peer's replies to the messages this end sent are not held behind the
    /// rate limit; one each, and an unsolicited message gets none.
    #[test]
    fn a_reply_to_what_this_end_sent_is_owed_one_for_one() {
        let mut owed = HashMap::new();
        assert!(!take_gossip_reply(&mut owed, "p"), "nothing sent: unsolicited");
        note_gossip_sent(&mut owed, "p");
        note_gossip_sent(&mut owed, "p");
        assert!(take_gossip_reply(&mut owed, "p"));
        assert!(take_gossip_reply(&mut owed, "p"));
        assert!(!take_gossip_reply(&mut owed, "p"), "one reply per message sent");
        assert!(!take_gossip_reply(&mut owed, "q"), "per link");
        for _ in 0..1000 {
            note_gossip_sent(&mut owed, "p");
        }
        assert_eq!(owed["p"], GOSSIP_OWED_MAX, "bounded");
    }

    /// The same unasked fingerprint is sent once until the peer speaks.
    #[test]
    fn a_repeated_fingerprint_is_not_sent_until_the_peer_speaks() {
        use crate::access_store::GossipMsg;
        let fp = |b: u8, want_fp: bool| {
            GossipMsg::Fingerprint { root: [0; 32], fp: [b; 32], count: 1, history_head: None, want_fp }.to_json()
        };
        let mut sent = HashMap::new();
        assert!(gossip_worth_sending(&mut sent, "p", &fp(1, false)));
        assert!(!gossip_worth_sending(&mut sent, "p", &fp(1, false)), "a repeat");
        assert!(gossip_worth_sending(&mut sent, "q", &fp(1, false)), "per link");
        assert!(gossip_worth_sending(&mut sent, "p", &fp(1, true)), "an ask always goes");
        assert!(gossip_worth_sending(&mut sent, "p", &fp(2, false)), "a change goes");
        sent.remove("p");
        assert!(gossip_worth_sending(&mut sent, "p", &fp(2, false)), "the peer spoke: again");
    }
}
