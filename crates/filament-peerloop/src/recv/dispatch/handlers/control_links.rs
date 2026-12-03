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
        queue_gossip_hello_with(&self.host, &self.reads.store_lane, pid, peer_key);
    }

    /// Handle an incoming access-object anti-entropy gossip message off the loop.
    pub(in crate::recv::dispatch) fn on_object_gossip(&mut self, pid: String, v: Value) {
        let Some(peer_key) = self.peer_device_key(&pid) else {
            return;
        };
        let Some(msg) = crate::access_store::GossipMsg::from_json(&v) else {
            return;
        };
        let config_dir = self.host.config_dir();
        if config_dir.as_os_str().is_empty()
            || !crate::access_store::PersistentAccessStore::exists(&config_dir)
        {
            return;
        }
        let self_key = self.host.device_pubkey_bytes();
        let connected = self.connected_device_peers();
        let log = self.log.clone();
        self.reads.store_lane.write(move || {
            let mut ps = match crate::access_store::PersistentAccessStore::open(&config_dir) {
                Ok(ps) => ps,
                Err(e) => {
                    log.debug(&format!("access gossip: failed to open store: {e}"));
                    return StoreDone::GossipOutbound { messages: Vec::new() };
                }
            };
            let now = crate::access_store::now_utc_secs();
            let (step, audit, _) = match ps.apply_gossip_verified(self_key.as_ref(), &peer_key, msg, now) {
                Ok(res) => res,
                Err(e) => {
                    log.debug(&format!("access gossip from {pid} failed: {e}"));
                    return StoreDone::GossipOutbound { messages: Vec::new() };
                }
            };
            let inserted = step.inserted.len();
            let outgoing = step.outgoing.into_iter().map(|m| m.to_json()).collect();
            let candidate_keys: Vec<[u8; 32]> = connected.iter().map(|(_, k)| *k).collect();
            let newly_cut_devices = if inserted > 0 {
                crate::access_store::cut_devices(
                    ps.store(),
                    self_key.as_ref(),
                    ps.local_state(),
                    &candidate_keys,
                    now,
                )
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
            StoreDone::GossipApplied {
                pid,
                outgoing,
                inserted,
                newly_cut_devices,
                tamper_alert,
                propagate_to,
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
            self.connected_device_peers(),
            subject,
            verb,
            outcome,
        );
    }
}

pub(in crate::recv::dispatch) fn queue_gossip_hello_with(
    host: &Arc<dyn HostServices>,
    store_lane: &StoreLane,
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
    store_lane.write(move || {
        let messages = match crate::access_store::PersistentAccessStore::open(&config_dir) {
            Ok(ps) => crate::access_store::build_gossip_fingerprints(
                &ps,
                self_key,
                &[(pid, peer_key)],
                crate::access_store::now_utc_secs(),
            ),
            Err(_) => Vec::new(),
        };
        StoreDone::GossipOutbound { messages }
    });
}

pub(in crate::recv::dispatch) fn record_access_history_with(
    host: &Arc<dyn HostServices>,
    store_lane: &StoreLane,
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
    store_lane.write(move || {
        let Ok(mut ps) = crate::access_store::PersistentAccessStore::open(&config_dir) else {
            return StoreDone::GossipOutbound { messages: Vec::new() };
        };
        let now = crate::access_store::now_utc_secs();
        if ps
            .append_history(&self_key, now, subject, verb, outcome, |m| {
                host.device_sign_bytes(m).map(|s| s.to_vec()).unwrap_or_default()
            })
            .is_err()
        {
            return StoreDone::GossipOutbound { messages: Vec::new() };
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
        let messages = crate::access_store::build_gossip_fingerprints(&ps, Some(self_key), &owner_peers, now);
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
    fn resolve_peer_device_key_ignores_unverified_announce_state() {
        let member_key = [0x11u8; 32];
        assert_eq!(resolve_peer_device_key(None, None), None);
        assert_eq!(resolve_peer_device_key(Some(member_key), None), Some(member_key));
        assert_eq!(resolve_peer_device_key(None, Some(member_key)), Some(member_key));
    }
}
