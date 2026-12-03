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
        let who = conn.link(&pid).filter(|l| l.trusted).and_then(|l| l.verified_name.clone());
        match (conn.lan.clone(), who) {
            (Some(svc), Some(name)) => {
                let (host, v, pid) = (host.clone(), v.clone(), pid.clone());
                store_lane.write(move || {
                    let paired = host
                        .devices_load()
                        .iter()
                        .any(|(n, _)| n.eq_ignore_ascii_case(&name));
                    let learned = paired && svc.learn(&name, &v);
                    StoreDone::LanLearned { pid, name, paired, learned }
                });
            }
            _ => log.debug(&format!("lan: hello from {pid} ignored (identity not proven)")),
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

    /// `Some("fleet-policy")`.
    pub(in crate::recv::dispatch) fn on_fleet_policy(
        &mut self,
        pid: String,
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
        if let Some(ops) = v["ops"].as_array().filter(|ops| !ops.is_empty()) {
            let (store, ops, pid) = (ports.store.clone(), ops.clone(), pid.clone());
            store_lane.write(move || StoreDone::PolicyMerged {
                new_ops: store.merge_owner_cap_ops(&ops),
                pid,
            });
        }
    }

    /// `Some("reach-ping")`.
    pub(in crate::recv::dispatch) async fn on_reach_ping(
        &mut self,
        pid: String,
        v: Value,
        event_source: Option<net::SourceId>,
    ) {
        let RecvLoop {
            ref log,
            ref mut conn,
            ..
        } = *self;
        let conn = &mut **conn;
        if let Some(t) = conn.transport_of(&pid) {
            log.debug(&format!(
                "reach-pong start pid={pid} incoming={event_source:?} outgoing={:?}",
                t.source_id(),
            ));
            let result = t.send_control(&crate::daemon_ctl::liveness_pong(&v)).await;
            log.debug(&format!("reach-pong sent pid={pid} result={result:?}"));
        } else {
            log.debug(&format!("reach-pong not sent pid={pid}: no current transport"));
        }
    }

    /// `Some("reach-pong")`.
    pub(in crate::recv::dispatch) async fn on_reach_pong(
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
        // Only THIS loop's registry, bound to the link the pong
        // actually arrived on and the peer that link names. A pong
        // on another engine's link cannot complete this probe.
        ports.daemon.reach_pong(&conn, &pid, &v).await;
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

    pub(in crate::recv::dispatch) fn peer_device_key(&self, pid: &str) -> Option<[u8; 32]> {
        #[cfg(feature = "mesh")]
        let verified = self.mesh.l3_verified.get(pid).copied();
        #[cfg(not(feature = "mesh"))]
        let verified = None;
        resolve_peer_device_key(
            self.conn.link(pid).and_then(|l| l.identity_device_pub),
            verified,
        )
    }

    pub(in crate::recv::dispatch) fn connected_device_peers(&self) -> Vec<(String, [u8; 32])> {
        let mut out = Vec::new();
        for (pid, l) in &self.conn.links {
            if !l.transport.as_ref().is_some_and(|t| t.is_alive()) {
                continue;
            }
            if let Some(dk) = self.peer_device_key(pid) {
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

    /// Handle an incoming access-object anti-entropy gossip message off the loop.
    pub(in crate::recv::dispatch) fn on_object_gossip(&mut self, pid: String, v: Value) {
        let Some(peer_key) = self.peer_device_key(&pid) else {
            return;
        };
        let Some(mut msg) = crate::access_store::GossipMsg::from_json(&v) else {
            return;
        };
        let mut rate_exempt_candidate: Option<Vec<u8>> = None;
        if !allow_gossip_rate(&mut self.reads.gossip_rate, &pid) {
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
                endorsement: None,
            };
            rate_exempt_candidate = Some(candidate);
        }
        let config_dir = self.host.config_dir();
        if config_dir.as_os_str().is_empty() {
            return;
        }
        if !crate::access_store::PersistentAccessStore::exists(&config_dir) {
            if rate_exempt_candidate.is_some()
                || crate::access_store::PersistentAccessStore::has_files(&config_dir)
            {
                return;
            }
            let Some(trusted_user_pub) = self
                .ports
                .identity
                .local_device_cert()
                .map(|c| c.user_pub)
            else {
                return;
            };
            if !self
                .conn
                .link(&pid)
                .is_some_and(|l| l.fleet_proven() && l.identity_user_pub == Some(trusted_user_pub))
            {
                return;
            }
            let Some(self_key) = self.host.device_pubkey_bytes() else {
                return;
            };
            let now_inst = Instant::now();
            match msg {
                crate::access_store::GossipMsg::Fingerprint {
                    root, endorsement, ..
                } => {
                    let Some(end) = endorsement else {
                        return;
                    };
                    if !end.verify_for_root(&root, &trusted_user_pub) {
                        return;
                    }
                    if !self
                        .reads
                        .bootstrap_objects
                        .record_endorsement(root, end, now_inst)
                    {
                        return;
                    }
                    let reply = crate::access_store::GossipMsg::Fingerprint {
                        root,
                        fp: [0u8; 32],
                        count: 0,
                        history_head: None,
                        endorsement: None,
                    }
                    .to_json();
                    self.reads.store_lane.write(move || StoreDone::GossipOutbound {
                        messages: vec![(pid, reply)],
                    });
                }
                crate::access_store::GossipMsg::Buckets { root, buckets, .. } => {
                    self.reads.bootstrap_objects.prune_expired(now_inst);
                    if !self.reads.bootstrap_objects.has_root(&root) {
                        return;
                    }
                    let mut messages = Vec::new();
                    for (b, fp) in buckets.iter().enumerate() {
                        if *fp != [0u8; 32] {
                            let hmsg = crate::access_store::GossipMsg::Hashes {
                                root,
                                bucket: b as u8,
                                hashes: Vec::new(),
                            };
                            messages.push((pid.clone(), hmsg.to_json()));
                        }
                    }
                    if !messages.is_empty() {
                        self.reads
                            .store_lane
                            .write(move || StoreDone::GossipOutbound { messages });
                    }
                }
                crate::access_store::GossipMsg::Objects {
                    root,
                    objects,
                    endorsement,
                } => {
                    let verified_end = endorsement
                        .filter(|e| e.verify_for_root(&root, &trusted_user_pub));
                    let Some((end, staged)) = self.reads.bootstrap_objects.stage_objects(
                        root,
                        verified_end,
                        objects,
                        now_inst,
                    ) else {
                        return;
                    };
                    let connected = self.connected_device_peers();
                    let cache = self.reads.access_cache.clone();
                    let log = self.log.clone();
                    self.reads.store_lane.write(move || {
                        let now = crate::access_store::now_utc_secs();
                        let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
                        match crate::access_store::try_bootstrap_from_objects(
                            &config_dir,
                            &self_key,
                            &trusted_user_pub,
                            &end,
                            root,
                            &staged,
                            now,
                            &verifier,
                        ) {
                            Ok(Some(ps)) => {
                                cache.invalidate();
                                let newly_cut_devices = crate::access_store::all_cut_devices(
                                    ps.store(),
                                    Some(&self_key),
                                    ps.local_state(),
                                    now,
                                );
                                let cuts: std::collections::BTreeSet<[u8; 32]> =
                                    newly_cut_devices.iter().copied().collect();
                                let privs = crate::access_store::privileged_signers(
                                    ps.store(),
                                    Some(&self_key),
                                    ps.local_state(),
                                    now,
                                );
                                let held = crate::access_store::held_hashes_from_store(ps.store());
                                cache.set_snapshots_for_rev(
                                    crate::access_store::CutSnapshot::Active(cuts),
                                    privs,
                                    held,
                                    ps.revision(),
                                    now,
                                );
                                let inserted = ps.store().len();
                                let fp_msg = crate::access_store::make_fingerprint_msg_with_endorsement(
                                    ps.store(),
                                    Some(&self_key),
                                    crate::access_store::GossipPeerScope::OwnerEnrolled,
                                    now,
                                    ps.local_state().migration_endorsement.clone(),
                                )
                                .to_json();
                                let others: Vec<(String, [u8; 32])> = connected
                                    .into_iter()
                                    .filter(|(p, k)| *p != pid && !newly_cut_devices.contains(k))
                                    .take(4)
                                    .collect();
                                let propagate_to = crate::access_store::build_gossip_fingerprints(
                                    &ps,
                                    Some(self_key),
                                    &others,
                                    now,
                                );
                                StoreDone::GossipApplied {
                                    pid,
                                    outgoing: vec![fp_msg],
                                    inserted,
                                    newly_cut_devices,
                                    tamper_alert: None,
                                    propagate_to,
                                }
                            }
                            Ok(None) => StoreDone::GossipOutbound { messages: Vec::new() },
                            Err(e) => {
                                log.debug(&format!("access bootstrap failed: {e}"));
                                StoreDone::GossipOutbound { messages: Vec::new() }
                            }
                        }
                    });
                }
                _ => {}
            }
            return;
        }
        let self_key = self.host.device_pubkey_bytes();
        let connected = self.connected_device_peers();
        let log = self.log.clone();
        let cache = self.reads.access_cache.clone();
        self.reads.store_lane.write(move || {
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
                let (step, audit, _) = ps.apply_gossip_verified(self_key.as_ref(), &peer_key, msg, now)?;
                if ps.last_truncated_bytes() > 0 {
                    log.say(&format!(
                        "access store: trimmed {} trailing bytes in {}",
                        ps.last_truncated_bytes(),
                        ps.dir().display()
                    ));
                }
                let inserted = step.inserted.len();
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
                    let others: Vec<(String, [u8; 32])> = connected
                        .into_iter()
                        .filter(|(p, k)| *p != pid && !newly_cut_devices.contains(k))
                        .take(2)
                        .collect();
                    crate::access_store::build_gossip_fingerprints(&ps, self_key, &others, now)
                } else {
                    Vec::new()
                };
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
                    newly_cut_devices,
                    tamper_alert,
                    propagate_to,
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
        drop_cut_link_on_bind(self.conn, pid, self.log.as_ref());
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
    log: &dyn LogSink,
) {
    let refusal = crate::refusal::Refusal::new(crate::refusal::Code::CertRevoked, None);
    let mut f = json!({ "type": "link-revoked", "reason": refusal.reason });
    refusal.annotate(&mut f);
    conn.drop_link_after_refusal(pid, f);
    log.say(&format!(
        "closed the link to '{pid}': frozen or removed in access store"
    ));
}

pub(in crate::recv::dispatch) fn check_peer_cut(
    access_cache: &crate::access_store::SharedAccessStore,
    peer_key: &[u8; 32],
) -> bool {
    access_cache.is_peer_cut(peer_key)
}

pub(in crate::recv::dispatch) fn allow_gossip_rate(
    map: &mut HashMap<String, (Instant, u32)>,
    pid: &str,
) -> bool {
    const WINDOW: Duration = Duration::from_secs(10);
    const MAX_PER_WINDOW: u32 = 16;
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
    store_lane.write(move || {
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
    store_lane.write(move || {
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
        StoreDone::GossipOutbound { messages }
    });
}

pub(crate) fn resolve_peer_device_key(
    identity_pub: Option<[u8; 32]>,
    l3_verified_pub: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    identity_pub.or(l3_verified_pub)
}

#[cfg(test)]
mod tests {
    use super::resolve_peer_device_key;

    #[test]
    fn peer_key_comes_from_verified_announce() {
        let member_key = [0x11u8; 32];
        assert_eq!(resolve_peer_device_key(None, None), None);
        assert_eq!(resolve_peer_device_key(Some(member_key), None), Some(member_key));
        assert_eq!(resolve_peer_device_key(None, Some(member_key)), Some(member_key));
    }
}
