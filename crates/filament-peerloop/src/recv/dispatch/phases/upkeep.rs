//! The periodic upkeep phases: link health, liveness, sweeps, reconciles,
//! renewals, local discovery, warm holds and the devices scan.

use super::*;

impl RecvLoop<'_> {
    /// Links whose transport died (budget phase `link-health`).
    pub(in crate::recv::dispatch) async fn link_health(&mut self) {
        let RecvLoop {
            ref log,
            #[cfg(feature = "pty-server")]
            ref mut ports,
            ref mut conn,
            ref sync_tasks,
            ref mut loop_budget,
            fleet: FleetLinks {
                ref mut fleet_unlisted_hellos,
                ..
            },
            #[cfg(feature = "pty-server")]
            ref mut l2_muxes,
            #[cfg(feature = "pty-server")]
            ref mut pty_bindings,
            run: RunArgs {
                daemon,
                ..
            },
            ticks: Ticks {
                ref mut last_link_health,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // Link self-heal (#3): drop links whose transport has DIED so the KnownPeer
        // re-dial (re-pushed on signaling reconnect + periodic sync) can rebuild
        // them. Same action as the on-demand DropLink handler, just proactive; the
        // L3 route is intentionally NOT retracted (continuity), so the re-establish's
        // add_peer swaps the fresh transport under the same overlay IP. We do NOT
        // re-dial here on purpose (single-driver = the model's proven, churn-free
        // recovery; a both-ends timer re-dial storms).
        loop_budget.enter("link-health");
        if daemon && last_link_health.elapsed() >= Duration::from_secs(8) {
            *last_link_health = Instant::now();
            let dead: Vec<String> = conn
                .links
                .iter()
                // Down, and retired by the one rule for that
                // (`down_retires_link`): a silent peer on an open transport
                // keeps its link while its carrier ends itself on silence.
                .filter(|(pid, _)| {
                    matches!(
                        conn.link_liveness(pid),
                        crate::link_manager::liveness::Liveness::Down
                    ) && conn.down_retires_link(pid)
                })
                .map(|(pid, _)| pid.clone())
                .collect();
            for pid in dead {
                log.debug(&format!(
                    "tunlion: link to '{pid}' died, dropping so it can re-connect"
                ));
                // A link that died while its device was not admitted is
                // retired with its sid backed off (`Conn::retire_down_link`,
                // the same retire the verdict's repair takes), so the
                // re-announced contact is not redialled every sync tick. Its
                // held hello goes with the link.
                fleet_unlisted_hellos.remove(&pid);
                // Drop first: its close releases a sync task parked in a write.
                let back_off = conn.link_unadmitted(&pid);
                conn.retire_down_link(&pid, back_off);
                sync_tasks.cancel_sync_for_pid(&pid, log.as_ref()).await;
                // Removing the mux is not ending its streams: every served
                // session holds its own Arc, so a bare remove left a remote
                // exec's stdin pipe open and its command running for as long
                // as the command liked (observed: five minutes of `sleep`
                // after the initiator was gone). End them, and detach the
                // shells this link carried so their idle reaper runs.
                #[cfg(feature = "pty-server")]
                crate::recv::servers::shell::retire_link(
                    &ports,
                    &pid,
                    &mut *l2_muxes,
                    &mut *pty_bindings,
                )
                .await;
            }
        }
    }

    /// Liveness of the live links, observed (budget phase `liveness`).
    pub(in crate::recv::dispatch) async fn liveness(&mut self) {
        let RecvLoop {
            ref mut ports,
            ref mut conn,
            ref mut loop_budget,
            run: RunArgs {
                daemon,
                ..
            },
            ticks: Ticks {
                ref mut last_liveness_observe,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // LIVENESS OBSERVATION: a device with a live link is alive regardless of
        // traffic. Refresh lastSeen periodically for linked devices so an idle
        // but connected device never decays against its offline budget. This is
        // a PERIODIC OBSERVATION of link-up state, deliberately not an event
        // fired by message receipt (a traffic-driven refresh would reap healthy
        // quiet devices exactly the way xats reaped chief-ux).
        loop_budget.enter("liveness");
        if daemon && last_liveness_observe.elapsed() >= Duration::from_secs(8) {
            *last_liveness_observe = Instant::now();
            let live: Vec<String> = conn
                .links
                .iter()
                // At the manager's Up verdict only: identity proven and
                // heartbeat answering on this generation.
                .filter(|(pid, _)| {
                    conn.link_liveness(pid).answering()
                })
                // Only under a proved name: a name a peer gave itself must
                // not keep another device's record "last seen".
                .filter_map(|(_, l)| crate::petname::overlay_record_name(l.verified_name.as_deref()))
                .collect();
            for record in live {
                let store = ports.store.clone();
                tokio::spawn(async move {
                    let _ = crate::sim_rt::run_blocking(move || {
                        store.devices_touch(&record, None, None);
                    })
                    .await;
                });
            }
        }
    }

    /// The devices sweep, a locked read-modify-write of devices.json run off
    /// the loop (budget phase `sweep`).
    pub(in crate::recv::dispatch) async fn sweep(&mut self) {
        let RecvLoop {
            ref log,
            ref mut ports,
            ref mut loop_budget,
            run: RunArgs {
                daemon,
                ..
            },
            ticks: Ticks {
                ref mut last_sweep,
                ref mut sweep_job,
                ..
            },
            ..
        } = *self;
        // SWEEP: mark lapsed delegated records whose effective deadline has
        // passed and which no observation revived. Runs every 30s; keeps the
        // record as evidence (option b, decided deliberately), EXCEPT an
        // ephemeral device's and an ended fleet sibling's, which are removed
        // (DeviceStore::devices_sweep_lapsed).
        loop_budget.enter("sweep");
        //
        // The sweep is a locked read-modify-write of devices.json with fsyncs
        // (and its backup), so it runs on a blocking thread and its result is
        // reported on a later pass. Run inline it held the loop for as long as
        // the disk took: busy passes of 1011 ms in this stretch on a daemon
        // that was never paused (chaos finding d5fc523a8b, O11), and 100 to
        // 220 ms per sweep with only the disk loaded.
        if sweep_job.as_ref().is_some_and(|j| j.is_finished()) {
            if let Some(Ok(lapsed)) = match sweep_job.take() {
                Some(j) => Some(j.await),
                None => None,
            } {
                if lapsed > 0 {
                    log.say(&format!(
                        "{} {lapsed} device(s) lapsed or ended (offline past their budget, lease over, or removed by the owner)",
                        log.paint(Tone::Warn, log.glyph_warn())
                    ));
                }
            }
        }
        if daemon && sweep_job.is_none() && last_sweep.elapsed() >= Duration::from_secs(30) {
            *last_sweep = Instant::now();
            let store = ports.store.clone();
            *sweep_job = Some(tokio::task::spawn_blocking(move || {
                store.devices_sweep_lapsed(filament_id::now_secs())
            }));
        }
    }

    /// The WireGuard peer reconcile (budget phase `wg-reconcile`).
    pub(in crate::recv::dispatch) async fn wg_reconcile(&mut self) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut loop_budget,
            run: RunArgs {
                daemon,
                ..
            },
            mesh: MeshState {
                ref l3,
                ref mut wg,
                ..
            },
            ticks: Ticks {
                ref mut last_wg_check,
                ..
            },
            ..
        } = *self;
        // WIREGUARD RECONCILE. On a timer, and deliberately NOT on an event.
        //
        // The first version hooked the moment a peer joined the L3 plane, which
        // is when its ANNOUNCE arrives. A link that starts relayed and upgrades
        // to direct upgrades AFTER that, so the hook saw the relay transport and
        // declined forever: the rig showed "DIRECT-CONNECT ok (route:
        // direct-quic)" in the same log as "WireGuard skipped". Reconciling on a
        // tick is order-independent, picks up a link that goes direct later, and
        // is idempotent, which an event hook can only approximate.
        //
        // Nothing here waits on the peer: an offer is one control message, and
        // the answer arrives as its own event (`wg-key-ack`). The tick also
        // re-offers while an offer is unanswered (proofs/wg_psk_model.py P4).
        loop_budget.enter("wg-reconcile");
        if daemon
            && last_wg_check.elapsed() >= Duration::from_secs(10)
            && host
                .settings_get_str("wireguard")
                .map(|v| v == "on" || v == "true")
                .unwrap_or(false)
        {
            *last_wg_check = Instant::now();
            if let Some(l3) = l3.as_ref() {
                if ports.daemon.wg_usable() {
                    let Some(ours) = l3.my_addr().map(std::net::IpAddr::V6) else { return };
                    let mut seen = std::collections::HashSet::new();
                    for (who, addr, t) in l3.peers_with_transport().await {
                        // One entry per peer: a peer with several links is
                        // listed once per link, all on the same route.
                        if !seen.insert(addr) {
                            continue;
                        }
                        // The one gate (wg_exchange::wg_link): a direct QUIC
                        // connection. A WebRTC link, direct or relayed, has no
                        // exporter for the preshared key and no UDP endpoint
                        // for WireGuard, so it never reaches the exchange.
                        let Some((qc, _)) = crate::wg_exchange::wg_link(&*t) else { continue };
                        // One initiator per pair; the other end only answers.
                        if !crate::wg_exchange::initiator(ours, addr) {
                            continue;
                        }
                        let id = match filament_transport::direct::wg_psk::link_id(&qc) {
                            Ok(id) => id,
                            Err(e) => {
                                log.debug(&format!("  wg: no link id for {who} ({e})"));
                                continue;
                            }
                        };
                        let configured = ports.daemon.wg_peer_configured(&addr.to_string());
                        if !wg.wants_offer(addr, id, configured) {
                            continue; // at rest: this connection's key is installed
                        }
                        let (pubkey, port) = match ports.daemon.wg_local_offer() {
                            Ok(v) => v,
                            Err(e) => {
                                log.debug(&format!("  wg: cannot bring up the interface ({e})"));
                                continue;
                            }
                        };
                        let seq = wg.offer(addr, id, qc);
                        // Straight down the peer's own transport: the control
                        // channel every other tunlion message uses.
                        let _ = t
                            .send_control(&crate::wg_exchange::message(
                                "wg-key", &pubkey, port, seq, &id,
                            ))
                            .await;
                        log.debug(&format!("  wg: offered our key to {who} (seq {seq})"));
                    }
                    // A WireGuard peer whose path is dead carries nothing, even
                    // while QUIC is up: take its route out of the tunnel so its
                    // traffic goes back to the QUIC plane. The initiator then
                    // offers again (proofs/wg_psk_model.py P6, P7).
                    for gone in ports.daemon.wg_withdraw_stale() {
                        if let Ok(a) = gone.parse() {
                            wg.forget(a);
                        }
                    }
                }
            }
        }
    }

    /// The route reconcile (budget phase `route-reconcile`).
    pub(in crate::recv::dispatch) async fn route_reconcile(&mut self) {
        let RecvLoop {
            ref mut loop_budget,
            run: RunArgs {
                daemon,
                ..
            },
            mesh: MeshState {
                ref l3,
                ..
            },
            ticks: Ticks {
                ref mut last_route_reconcile,
                ..
            },
            ..
        } = *self;
        // ROUTE RECONCILE: re-evaluate installed routes on a timer, not only on
        // an inbound announce. The case that matters most is a peer going
        // SILENT, and a silent peer sends no announce, so an announce-driven
        // reconciler is deaf to exactly the event it most needs to hear. For an
        // exit node that gap is the difference between a stale entry and a
        // machine holding a default route into a tunnel nobody is carrying.
        loop_budget.enter("route-reconcile");
        if daemon && last_route_reconcile.elapsed() >= Duration::from_secs(15) {
            *last_route_reconcile = Instant::now();
            if let Some(l3) = l3.as_ref() {
                l3.reconcile_routes().await;
            }
        }
    }

    /// Certificate renewals due (budget phase `cert-renewal`).
    pub(in crate::recv::dispatch) async fn cert_renewal(&mut self) {
        let RecvLoop {
            ref mut ports,
            ref mut conn,
            ref mut loop_budget,
            run: RunArgs {
                daemon,
                ..
            },
            ticks: Ticks {
                ref mut last_renewal_check,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // RENEWAL: ask a primary to re-sign this device's certificate before it
        // expires. ON A TIMER, not only when a link comes up: a device that
        // stays connected for its whole certificate lifetime would otherwise
        // never re-check and would expire while online, which is exactly the
        // silent death renewal exists to prevent. Found by running it, not by
        // reading it: the link-up trigger alone left a live device dying.
        //
        // Cheap: `maybe_request_cert_renewal` returns immediately unless this
        // device is a fleet member whose certificate is in its last third, so
        // the common case is a few comparisons. It asks every live peer because
        // only a primary can answer and we do not know which one that is.
        loop_budget.enter("cert-renewal");
        if daemon && last_renewal_check.elapsed() >= Duration::from_secs(30) {
            *last_renewal_check = Instant::now();
            let live: Vec<String> = conn
                .links
                .keys()
                .filter(|pid| {
                    conn.link_liveness(pid).answering()
                })
                .cloned()
                .collect();
            for pid in live {
                ports.identity.maybe_request_cert_renewal(&conn, &pid).await;
            }
        }
    }

    /// Refusal is not silence: stamp, on every pass, the contact this
    /// member's link entries show, live or not, for a peer that proved its
    /// device key on that link (`access_gate::peer_device_key`): a handshake
    /// that completed, or one that proved the key and was then refused,
    /// failed or backed off. A key a peer only names, or a presence name, is
    /// a claim and counts for nothing. The stamps (raw clock; judged on the
    /// effective one) outlive the entries, so retiring a link sooner never
    /// makes a device that was there look silent. Once per second at most.
    pub(in crate::recv::dispatch) fn note_link_attempts(&mut self) {
        let now = self.host.now_secs();
        let RecvLoop {
            ref conn,
            reads: StoreReads {
                ref mut ephemeral_last_seen,
                ref mut ephemeral_attempt_tick,
                ..
            },
            ..
        } = *self;
        if *ephemeral_attempt_tick == now {
            return;
        }
        *ephemeral_attempt_tick = now;
        crate::authkey_access::note_attempts(
            conn.links.values().filter_map(crate::access_gate::peer_device_key),
            now,
            ephemeral_last_seen,
        );
    }

    /// The one place a link is told to sync: see [`links_due_hello`].
    pub(in crate::recv::dispatch) fn link_sync(&mut self) {
        let seen: Vec<LinkSeen> = self
            .conn
            .links
            .iter()
            .map(|(pid, l)| LinkSeen {
                pid: pid.clone(),
                transport_id: l.transport_id,
                up: self.conn.link_liveness(pid).answering(),
                peer_key: self.gossip_peer_key(pid),
            })
            .collect();
        let objects = self.reads.access_cache.objects_now();
        let due = links_due_hello(&seen, objects, &mut self.ticks.hello_sent);
        for (pid, dk) in due {
            self.queue_gossip_hello(&pid, dk);
        }
    }

    /// A device whose fleet hello this member refused for an unknown key is
    /// greeted again the moment the store vouches for that key (its enrolment
    /// arrived): dialled when no link holds it, asked for a fresh hello on the
    /// link that does. Event-driven on the store's state, read lock-free each
    /// pass; nothing waits for the peer's own redial.
    pub(in crate::recv::dispatch) async fn regreet_enrolled(&mut self) {
        if self.fleet.fleet_awaiting_enrol.is_empty() {
            return;
        }
        let (due, gone) = {
            let cache = &self.reads.access_cache;
            let conn = &self.conn;
            let verified = &self.fleet.fleet_verified;
            crate::recv::fleet::regreet_due(
                &self.fleet.fleet_awaiting_enrol,
                |k| cache.mesh_vouches_now(k) || cache.owner_device_now(k),
                |p| conn.links.contains_key(p),
                |p| conn.roster.contains_key(p),
                |p| verified.contains(p),
            )
        };
        for pid in gone {
            self.fleet.fleet_awaiting_enrol.remove(&pid);
        }
        for (pid, how) in due {
            let Some(key) = self.fleet.fleet_awaiting_enrol.remove(&pid) else { continue };
            let short = &hex::encode(key)[..16];
            match how {
                crate::recv::fleet::Regreet::Dial => {
                    let Some(presence) = self.conn.roster.get(&pid).cloned() else { continue };
                    self.log.say(&format!("fleet: device {short} is enrolled now; dialling {pid} again"));
                    let r = self.conn.maybe_adopt(&presence, true).await;
                    if let Err(e) = r {
                        self.log.debug(&format!("fleet: dialling {pid} again failed: {e}"));
                    }
                }
                crate::recv::fleet::Regreet::Hello => {
                    let (Some(t), Some(nonce)) = (self.conn.transport_of(&pid), self.fleet.bind_ours.get(&pid).cloned()) else {
                        continue;
                    };
                    self.log.say(&format!("fleet: device {short} is enrolled now; asking {pid} for its hello again"));
                    let _ = t
                        .send_control(&json!({
                            "type": "l3-nonce",
                            "nonce": base64::engine::general_purpose::STANDARD.encode(&nonce),
                        }))
                        .await;
                }
            }
        }
    }

    /// Periodic anti-entropy object gossip with 1-2 live neighbours in rotation.
    pub(in crate::recv::dispatch) fn object_gossip(&mut self) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut conn,
            ref mut loop_budget,
            run: RunArgs { daemon, .. },
            reads: StoreReads {
                ref store_lane,
                ref access_cache,
                ref mut ephemeral_last_seen,
                ref mut ephemeral_watch_start,
                ref mut ephemeral_watch_tick,
                ref mut ephemeral_linkless,
                ref mut mesh_backoff,
                ..
            },
            ticks: Ticks {
                ref mut last_gossip,
                ref mut gossip_cursor,
                ..
            },
            sig: SignalingHeal {
                ref signaling_down_since,
                ..
            },
            ..
        } = *self;
        loop_budget.enter("object-gossip");
        if !daemon || last_gossip.elapsed() < Duration::from_secs(10) {
            return;
        }
        *last_gossip = Instant::now();
        let config_dir = host.config_dir();
        let host_now = host.now_secs();
        if config_dir.as_os_str().is_empty()
            || !crate::access_store::PersistentAccessStore::exists(&config_dir)
        {
            return;
        }
        let now_sec = host.now_secs();
        // Claims made by another device about this one are refused by the
        // runtime guard; say each refusal once, at info.
        for line in crate::self_guard::drain_refusals() {
            log.say(&line);
        }
        let signaling_down = signaling_down_since.is_some();
        crate::recv::dispatch::prune_mesh_backoff(mesh_backoff, Instant::now());
        let mut peers: Vec<(String, [u8; 32])> = Vec::new();
        for (pid, l) in &conn.links {
            if !conn.link_liveness(pid).answering() {
                continue;
            }
            let dk = crate::access_gate::peer_device_key(l);
            if let Some(dk) = dk {
                ephemeral_last_seen.insert(dk, now_sec);
                peers.push((pid.clone(), dk));
                // A presence uid that now carries a proved, uncut key is not
                // the device that was turned away under it.
                if access_cache.peer_standing(&dk) == crate::access_store::PeerStanding::Admitted {
                    if let Some(uid) = l.uid.as_deref() {
                        mesh_backoff.remove(uid);
                    }
                }
            }
        }
        // A member that slept, whose signaling is down, or that has just
        // regained links after having none, has heard nobody: it watches
        // again from now, and signs nothing while it cannot hear (SLEEP-SAFE).
        let regained = *ephemeral_linkless && !peers.is_empty();
        *ephemeral_linkless = peers.is_empty();
        *ephemeral_watch_start = crate::authkey_access::next_watch_start(
            *ephemeral_watch_start,
            *ephemeral_watch_tick,
            now_sec,
            signaling_down || regained,
        );
        *ephemeral_watch_tick = Some(now_sec);
        let ephemeral_watch_start = *ephemeral_watch_start;
        let mut selected = Vec::new();
        if !peers.is_empty() {
            peers.sort_by(|a, b| a.0.cmp(&b.0));
            let n = peers.len();
            let start = *gossip_cursor % n;
            let pick_count = n.min(2);
            selected.reserve(pick_count);
            for i in 0..pick_count {
                selected.push(peers[(start + i) % n].clone());
            }
            *gossip_cursor = (start + pick_count) % n;
        }

        let candidate_keys: Vec<[u8; 32]> = peers.iter().map(|(_, k)| *k).collect();
        let last_seen_snap = ephemeral_last_seen.clone();
        let self_key = host.device_pubkey_bytes();
        let host_for_sign = host.clone();
        let log_for_lane = log.clone();
        let cache = access_cache.clone();
        store_lane.write("access tick", move || {
            match cache.with_store(&config_dir, |ps| {
                let raw_now = host_now;
                // One clock: stamps are judged, and records signed, on this
                // device's effective clock.
                let now = crate::access_store::effective_now(raw_now, ps.store(), self_key.as_ref(), ps.local_state());
                // The recorder's liveness map: the key this link authenticated
                // (peer_device_key). The gossip path also records the
                // L3-verified key it accepts, immediately before applying a
                // departure; the two views can differ on an L3-only link. It
                // covers key-joined members, which never gossip with us.
                let _ = ps.record_seen(self_key.as_ref(), &last_seen_snap, raw_now);
                // A device an owned key admitted gets its owner Enrol from any
                // owner device that sees it, with no prompt (the key carried
                // the owner's consent). A device with no owner key here does
                // nothing; another owner device will.
                for dk in crate::authkey_access::enrol_owned_devices_here(&config_dir, ps, self_key.as_ref(), now) {
                    log_for_lane.say(&crate::authkey_access::owned_enrol_line(&dk));
                }
                if let Some(sk) = self_key.filter(|_| !signaling_down) {
                    let due = crate::authkey_access::due_ephemeral_departures(
                        ps.store(),
                        &sk,
                        ps.local_state(),
                        &last_seen_snap,
                        ephemeral_watch_start,
                        raw_now,
                    );
                    for dk in due {
                        if crate::self_guard::refuse_claim_about(Some(&sk), &dk, "departure record", "this device") {
                            continue;
                        }
                        let signed = tunlion_objects::Signed::sign(
                            tunlion_objects::Object::Left { device: dk, at: now },
                            tunlion_objects::PublicKey::ed25519(sk),
                            |m| {
                                host_for_sign
                                    .device_sign_bytes(m)
                                    .map(|s| s.to_vec())
                                    .unwrap_or_default()
                            },
                        );
                        if ps.insert_signed(&signed).is_ok() {
                            log_for_lane.say(&format!(
                                "ephemeral device {} left (unheard for {}s); departure recorded by this device {}",
                                &crate::access_store::device_id(&dk)[..16],
                                crate::test_hooks::ephemeral_unheard_secs(),
                                &crate::access_store::device_id(&sk)[..16],
                            ));
                        }
                    }
                }
                cache.publish_read(ps.store(), ps.local_state(), ps.revision(), self_key.as_ref(), now);
                let msgs = if selected.is_empty() {
                    Vec::new()
                } else {
                    crate::access_store::build_gossip_fingerprints(
                        ps,
                        self_key,
                        &selected,
                        now,
                    )
                };
                let ak_chans: std::collections::BTreeSet<String> =
                    crate::authkey_access::active_authkey_channels(
                        ps.store(),
                        self_key.as_ref(),
                        ps.local_state(),
                        now,
                    )
                    .into_iter()
                    .collect();
                let mesh_ch = crate::authkey_access::mesh_channel(ps.store());
                let lapsed = crate::authkey_access::lapsed_key_joined_devices(
                    ps.store(),
                    self_key.as_ref(),
                    ps.local_state(),
                    &candidate_keys,
                    now,
                );
                Ok((msgs, ak_chans, mesh_ch, lapsed))
            }) {
                Ok((messages, authkey_channels, mesh_channel, lapsed_devices)) => {
                    StoreDone::AccessTick {
                        messages,
                        authkey_channels,
                        mesh_channel,
                        lapsed_devices,
                    }
                }
                Err(_) => {
                    cache.publish_unreadable();
                    StoreDone::AccessTick {
                        messages: Vec::new(),
                        authkey_channels: std::collections::BTreeSet::new(),
                        mesh_channel: None,
                        lapsed_devices: Vec::new(),
                    }
                }
            }
        });
    }

    /// Mount health (budget phase `mount-health`).
    pub(in crate::recv::dispatch) async fn mount_health(&mut self) {
        let RecvLoop {
            ref host,
            ref mut ports,
            ref mut loop_budget,
            run: RunArgs {
                daemon,
                ..
            },
            ticks: Ticks {
                ref mut last_mount_check,
                ..
            },
            ..
        } = *self;
        // Daemon-managed mount health check: the host server owns the mount
        // table and the child processes; the loop only paces it.
        loop_budget.enter("mount-health");
        if daemon && last_mount_check.elapsed() >= Duration::from_secs(30) {
            *last_mount_check = Instant::now();
            ports.daemon.mount_health_tick(host.as_ref()).await;
        }
    }

    /// Local-network dials and the discovery state (budget phase `lan-dial`).
    pub(in crate::recv::dispatch) async fn lan_dial(&mut self) {
        let RecvLoop {
            ref host,
            ref mut ports,
            ref mut conn,
            ref mut loop_budget,
            reads: StoreReads {
                ref store_lane,
                ..
            },
            sig: SignalingHeal {
                ref mut signaling_down_since,
                ..
            },
            mesh: MeshState {
                ref l3,
                ..
            },
            ticks: Ticks {
                lan_started,
                ref mut last_lan_dial,
                ref mut lan_state_job,
                ref mut lan_round_planning,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // Local discovery: dial remembered addresses of paired devices we have
        // no link to, for as long as the server is unreachable, and at start
        // (until 40 s) for any device signaling has not linked within the
        // online grace. Every 15 s.
        loop_budget.enter("lan-dial");
        if conn.lan.is_some()
            && last_lan_dial.map_or(lan_started.elapsed() >= Duration::from_millis(300), |t| t.elapsed() >= Duration::from_secs(15))
        {
            *last_lan_dial = Some(Instant::now());
            // A temp-file write with an fsync: off the loop, one at a time.
            // The same job keeps the far address of every working direct
            // link to a paired device, direct QUIC or WebRTC, the path a
            // re-dial without the server tries (`LanStore::learn_path`).
            if let Some(l) = conn.lan.as_ref() {
                if lan_state_job.as_ref().is_none_or(|j| j.is_finished()) {
                    let (l, dir) = (l.clone(), host.config_dir());
                    let paths = crate::lan_glue::direct_paths(conn);
                    *lan_state_job = Some(tokio::spawn(async move {
                        let paths = crate::lan_glue::far_ips(paths).await;
                        let _ = tokio::task::spawn_blocking(move || {
                            for (name, ip) in paths {
                                l.store.learn_path(&name, ip);
                            }
                            l.write_state(&dir)
                        })
                        .await;
                    }));
                }
            }
            let offline = signaling_down_since.is_some();
            let since = lan_started.elapsed();
            if filament_transport::lan::may_dial(offline, since)
                && (offline || since < Duration::from_secs(40))
                && lan_round_planning.is_none_or(|t| t.elapsed() >= LAN_PLAN_STALE)
            {
                // The paired devices, their recorded overlay addresses and
                // their remembered LAN addresses are reads of store files: a
                // pass that read them inline held the loop for as long as a
                // loaded disk took (O11, lan-dial/BuildWake 1030 ms). Planned
                // on the StoreLane; the loop dials on the pass that applies
                // the plan (StoreDone::LanDialPlanned).
                if let Some(svc) = conn.lan.as_ref() {
                    *lan_round_planning = Some(Instant::now());
                    let plan = lan_dial_plan(host.clone(), ports.store.clone(), l3.clone(), svc.store.clone(), None, ports.identity.fleet_rv());
                    store_lane.run("lan dial plan", async move {
                        StoreDone::LanDialPlanned { beacon: None, offline, plan: plan.await }
                    });
                }
            }
        }
    }

    /// Warm links held to known peers (budget phase `warm-hold`).
    pub(in crate::recv::dispatch) async fn warm_hold(&mut self) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut conn,
            ref mut loop_budget,
            run: RunArgs {
                daemon,
                ..
            },
            mesh: MeshState {
                ref l3,
                ..
            },
            reads: StoreReads {
                ref authkey_channels,
                ref mesh_root_channel,
                ref mesh_backoff,
                ref read_lane,
                ref mut warm_in_flight,
                ref mut warm_ready,
                ref mut read_seqs,
                ref read_losses,
                ..
            },
            ticks: Ticks {
                ref mut last_warm_hold_tick,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // WARM-HOLD: periodically check for warm peers that need connections.
        // This keeps recently-used and explicitly configured peers connected
        // so `tunlion reach`/`ssh` is instant. Runs every 10s, daemon-only.
        loop_budget.enter("warm-hold");
        if !daemon {
            return;
        }
        // The tick decides on the paired devices and the warm settings, and
        // the dials it starts check bindings against the store: file reads
        // that held the loop for as long as a loaded disk took (O11,
        // warm-hold/BuildWake 2251 ms under a 250 ms store read). They are
        // read on the read lane; the tick runs on the pass that applies the
        // read (StoreDone::WarmRead), against that read and nothing else.
        if let Some((_, view, settings)) = warm_ready.take() {
            // Every online paired peer is kept warm (capped by warm-max); the
            // overlay routes over these links.
            let warm_scope = conn.scope_store_view(Some(Arc::new(view)));
            let _ = conn.warm_hold_tick_with(&settings).await;
            // Members the registry vouches for have no pairing record, so the
            // tick above cannot see them: it asks the same function the registry
            // does when it learns members.
            let _ = crate::recv::dispatch::dial_unlinked_members(
                conn,
                authkey_channels,
                mesh_root_channel,
                mesh_backoff,
                log.as_ref(),
            )
            .await;
            drop(warm_scope);
        }
        if last_warm_hold_tick.elapsed() >= Duration::from_secs(10)
            && !warm_in_flight.is_busy()
            && read_losses.warm.may_start(Instant::now())
        {
            *last_warm_hold_tick = Instant::now();
            let seq = warm_in_flight.start(&mut *read_seqs, ());
            let host = host.clone();
            read_lane.read(ReadLost::Warm(seq), move || StoreDone::WarmRead {
                seq,
                view: crate::conn::StoreView::read(host.as_ref()),
                settings: crate::conn::WarmSettings::read(host.as_ref()),
            });
        }
    }

    /// Fire the arms the cooldown refused while nothing was pending, once it
    /// ends (`owed_arm_step`, proofs/link_manager_model.py R3): the attempt
    /// replays the offer buffered for it. Reads nothing from the store.
    pub(in crate::recv::dispatch) async fn owed_fleet_arms(&mut self) {
        let RecvLoop {
            ref log,
            ref mut conn,
            ref mut loop_budget,
            fleet: FleetLinks {
                ref mut fleet_arm_at,
                ref mut fleet_arm_owed,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        loop_budget.enter("owed-arms");
        if fleet_arm_owed.is_empty() {
            return;
        }
        let now = Instant::now();
        // In pid order: the map's own order is not stable, and the arms it
        // starts must replay the same way every run.
        let mut owed: Vec<(String, OwedArm)> =
            fleet_arm_owed.iter().map(|(p, a)| (p.clone(), a.clone())).collect();
        owed.sort_by(|a, b| a.0.cmp(&b.0));
        for (pid, arm) in owed {
            let link_live = conn.link_liveness(&pid).answering();
            match owed_arm_step(
                fleet_arm_at.get(&pid).copied(),
                now,
                FLEET_ARM_COOLDOWN,
                conn.direct_pending.contains_key(&pid),
                conn.direct.buffered_offers.contains_key(&pid),
                link_live,
                conn.peer_standing_of(&pid).refuses(),
            ) {
                OwedStep::Wait => {}
                OwedStep::Drop => {
                    fleet_arm_owed.remove(&pid);
                }
                OwedStep::Fire => {
                    fleet_arm_owed.remove(&pid);
                    fleet_arm_at.insert(pid.clone(), now);
                    log.debug(&format!("fleet: owed arm for {pid} fired after the cooldown"));
                    match arm {
                        OwedArm::Pair { name, secret } => conn.start_direct(&pid, &secret).await,
                        OwedArm::Fleet { rv } => conn.start_direct_fleet(&pid, &rv).await,
                    }
                }
            }
        }
    }

    /// Queue the devices scan's store read (budget phase `devices-scan`).
    pub(in crate::recv::dispatch) fn devices_scan(&mut self) {
        let RecvLoop {
            ref log,
            ref host,
            ref loop_facts,
            ref mut ports,
            ref mut conn,
            ref mut devices,
            ref mut loop_budget,
            run: RunArgs {
                daemon,
                ..
            },
            fleet: FleetLinks {
                ref mut brokered,
                ref mut brokered_pids,
                ref mut fleet_verified,
                ref mut fleet_standing,
                ..
            },
            revoke: Revocation {
                ref mut revocation_snap,
                ref mut revocation_sweep_now,
                ref mut expired_unrouted,
                ref mut revocation_waiters,
                ref mut access_sync_waiters,
                ref revocation_reads,
                ..
            },
            reads: StoreReads {
                ref read_lane,
                ref mut scan_in_flight,
                ref mut read_seqs,
                ref mut read_losses,
                ..
            },
            ticks: Ticks {
                ref mut last_devices_scan,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // A link that went before it answered a waiting `access-sync` ends that wait.
        answer_finished_access_syncs(access_sync_waiters, conn);
        // C12 live-pairing: pick up devices paired AFTER we started (a separate
        // `tunlion pair` writes them into the shared store atomically). Re-read
        // every ~2s, subscribe to any channel we don't already watch, and feed
        // them into `devices` so the KnownPeer handler recognizes them. We never
        // re-subscribe existing channels or touch live links. Daemon-only: a
        // one-shot `recv`/`send` has a fixed roster for its short lifetime.
        loop_budget.enter("devices-scan");
        if daemon
            && !scan_in_flight.is_busy()
            && read_losses.scan.may_start(Instant::now())
            && (*revocation_sweep_now || last_devices_scan.elapsed() >= Duration::from_secs(2))
        {
            *last_devices_scan = Instant::now();
            // A fleet sibling whose certificate has run out loses its link on
            // this tick (the sweep below closes it), not on its next open.
            let now_s = identity::now_secs();
            if conn.links.values().any(|l| {
                l.is_sibling_link()
                    && l.identity_cert_expires.is_some_and(|e| e <= now_s)
            }) {
                *revocation_sweep_now = true;
            }
            // Any other link a hello admitted (a paired one) keeps its link,
            // but its fleet standing ends with the certificate.
            for pid in crate::recv::fleet::fleet_standing_expired(&conn.links, fleet_verified, now_s) {
                log.debug(&format!("fleet: {pid}'s certificate ended; its fleet standing ends, the link stays"));
                fleet_verified.remove(&pid);
                fleet_standing.forget(&pid);
            }
            // The store reads (revocation snapshot, the prune, every key's
            // revocation, the paired devices, every invitation) run on the
            // StoreLane; the pass that takes the result applies it
            // (StoreDone::DevicesScanned). The waiters asked before this read
            // is queued, so the read sees what they wrote.
            let forced = std::mem::take(revocation_sweep_now);
            let waiters = std::mem::take(revocation_waiters);
            let link_pubs: HashSet<[u8; 32]> =
                conn.links.values().filter_map(|l| l.swept_key()).collect();
            let broker_pubs: HashSet<[u8; 32]> = brokered
                .values()
                .map(|(_, b)| b.device_pub)
                .chain(brokered_pids.values().map(|b| b.device_pub))
                .collect();
            let access_pubs: HashSet<[u8; 32]> = conn
                .links
                .iter()
                .filter(|(pid, _)| !expired_unrouted.contains(*pid))
                .filter_map(|(_, l)| l.swept_key())
                .collect();
            let q = devices_scan::ScanQuery {
                prev_snap: revocation_snap.clone(),
                forced,
                held: devices.clone(),
                link_pubs,
                broker_pubs,
                access_pubs,
            };
            let seq = scan_in_flight.start(&mut *read_seqs, (forced, waiters));
            let (host, identity, reads) = (host.clone(), ports.identity.clone(), revocation_reads.clone());
            let facts = loop_facts.clone();
            read_lane.read(ReadLost::Scan(seq), move || {
                // Asked for by a revocation sync: the loop's facts hold the
                // change before the reply that follows this scan.
                if forced { facts.refresh(); }
                StoreDone::DevicesScanned {
                seq,
                facts: devices_scan::read(q, host.as_ref(), identity.as_ref(), reads.as_ref()),
                }
            });
        }
    }

    /// Deferred link drops, fleet offers whose grace ran out, and finished
    /// bootstraps (budget phase `reap`).
    pub(in crate::recv::dispatch) fn reap(&mut self) {
        let RecvLoop {
            ref log,
            ref mut ports,
            ref mut conn,
            ref tx,
            ref mut loop_budget,
            fleet: FleetLinks {
                ref mut fleet_deferred_offers,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // #28: discharge any deferred peer-left whose channel has gone idle/dead.
        loop_budget.enter("reap");
        conn.reap_deferred();
        // Grace expired: decide these offers normally rather than hold them.
        // Re-injected with `__fleet_waited` so the deferral above does not catch
        // them a second time and park them forever.
        {
            let now = Instant::now();
            let due: Vec<_> = fleet_deferred_offers
                .iter()
                .filter(|(_, _, dl)| now > *dl)
                .cloned()
                .collect();
            fleet_deferred_offers.retain(|(_, _, dl)| now <= *dl);
            for (p, mut ov, _) in due {
                log.debug(&format!(
                    "fleet: offer from {p} waited out its grace unverified; deciding it"
                ));
                ov.value["__fleet_waited"] = serde_json::Value::Bool(true);
                let _ = tx.send(ov.into_event(&p));
            }
        }
        // Warm-bootstrap waiters whose peer never acked get the typed miss
        // (the client falls back to the cold establish) and their silent
        // link is dropped.
        ports.daemon.reap_warm_bootstraps(tx);
    }

    /// Direct attempts that expired fall back to WebRTC (budget phase
    /// `direct-fallback`).
    pub(in crate::recv::dispatch) async fn direct_fallback(&mut self) -> Result<()> {
        let RecvLoop {
            ref log,
            ref mut conn,
            ref mut loop_budget,
            run: RunArgs {
                daemon,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // rung-1: direct attempt timed out → fall back to WebRTC (unchanged).
        // Unlike the sender call above, this receiver-side fallback routes
        // through maybe_adopt, so its ESTABLISH caller is indistinguishable
        // from ordinary adoption. Correlate DIRECT-FALLBACK with the following
        // ADOPT for the same peer; that sequence is not sound if peers recover
        // concurrently, so caller attribution alone is insufficient here.
        loop_budget.enter("direct-fallback");
        for (pid, info, (n, sec)) in conn.expired_direct() {
            conn.note_binding(&pid, (n.clone(), sec.clone()));
            let adopted = conn.maybe_adopt(&info, true).await.with_context(|| {
                format!("direct fallback adoption failed for peer {pid} on receive path")
            });
            peer_step(
                daemon,
                &pid,
                "direct fallback adoption",
                adopted,
                log.as_ref(),
            )?;
            if let Some(l) = conn.link_mut(&pid) {
                l.expected_secret = Some((n, sec));
            }
        }
        Ok(())
    }

    /// The L3 endpoint's state and its record (budget phase `l3-tick`).
    pub(in crate::recv::dispatch) async fn l3_tick(&mut self) {
        let RecvLoop {
            ref log,
            #[cfg(feature = "mesh")]
            ref host,
            ref mut conn,
            ref mut loop_budget,
            run: RunArgs {
                #[cfg(feature = "mesh")]
                daemon,
                ..
            },
            fleet: FleetLinks {
                #[cfg(feature = "mesh")]
                ref bind_ours,
                ..
            },
            mesh: MeshState {
                #[cfg(feature = "mesh")]
                ref l3,
                #[cfg(feature = "mesh")]
                ref l3_seen,
                #[cfg(feature = "mesh")]
                ref l3_verified,
                #[cfg(feature = "mesh")]
                ref mut l3_bound,
                #[cfg(feature = "mesh")]
                ref mut l3_route,
                #[cfg(feature = "mesh")]
                ref mut l3_status,
                #[cfg(feature = "mesh")]
                ref mut l3_last_ready,
                #[cfg(feature = "mesh")]
                ref mut l3_status_json,
                #[cfg(feature = "mesh")]
                ref mut last_l3_tick,
                #[cfg(feature = "mesh")]
                ref mut l3_state_job,
                ..
            },
            ..
        } = *self;
        loop_budget.enter("l3-tick");
        #[cfg(feature = "mesh")]
        if daemon && last_l3_tick.elapsed() >= Duration::from_secs(1) {
            *last_l3_tick = Instant::now();
            if let Some(m) = l3.as_ref() {
                let mode = l3_mode_word(m.is_userspace());
                if reconcile_l3_status(l3_status, l3_last_ready, m.l3_live(), mode) {
                    *l3_status_json = serde_json::to_value(&*l3_status).unwrap_or_else(|_| {
                        json!({"state": "down", "mode": "none", "reason": "L3 endpoint lost"})
                    });
                }
                // Off the loop: inline, this tmp-write + fsync + rename every
                // second held the loop as long as the disk took (chaos
                // finding ccf732bf9d, O11: 1020 ms in reap on a daemon that was
                // never paused; 200 ms typical with only the disk loaded). A
                // tick whose previous write is still running is skipped; the
                // record's readers allow it 6 s.
                if l3_state_job.as_ref().is_none_or(|j| j.is_finished()) {
                    if let Ok(text) = serde_json::to_string(&l3_status) {
                        let host = host.clone();
                        *l3_state_job =
                            Some(tokio::task::spawn_blocking(move || host.l3_state_report(&text)));
                    }
                }
                // Rebind verified peers to their current Up generation:
                // the datagram pump follows the link state (and the route
                // follows `route_link`, recv/l3_route.rs), so a replacement
                // transport takes over without waiting for a fresh announce
                // and without a daemon restart. A
                // peer whose link left Up asks for its redial here too
                // (the route-miss reaction), coalesced by the dial paths.
                let verified: Vec<(String, [u8; 32])> =
                    l3_verified.iter().map(|(k, v)| (k.clone(), *v)).collect();
                for (pid, pubkey) in verified {
                    let bound = {
                        let Some(link) = conn.link(&pid) else { continue };
                        let verdict = conn.link_liveness(&pid);
                        (link.transport_id, link.transport.clone(), link.verified_name.clone(), verdict)
                    };
                    let (transport_id, transport, verified_name, verdict) = bound;
                    let pumping = transport.as_ref().is_some_and(|t| m.pumping(&pid, t));
                    match verdict {
                        v if crate::link_manager::l3_pump_due(v.answering(), l3_bound.get(&pid) == Some(&transport_id), pumping) =>
                        {
                            let (Some(ann), Some(t)) =
                                (l3_seen.get(&pid).cloned(), transport)
                            else {
                                continue;
                            };
                            if crate::recv::fleet_bind::is_own_device(
                                &ann.pubkey,
                                host.overlay_pubkey().ok(),
                            ) {
                                continue;
                            }
                            let fps = link_fingerprints(conn, &pid).await;
                            let Some(cb) = in_binding(&t, &pid, bind_ours, fps.as_ref())
                            else {
                                continue;
                            };
                            if let Ok(ip) = ann.verify(&cb) {
                                let name =
                                    crate::mesh::l3_peer_name(verified_name.as_deref(), &pubkey);
                                let v4 = ann.addr_v4();
                                m.attach_peer(
                                    &pid,
                                    &name,
                                    ip.into(),
                                    Some(v4),
                                    Some(pubkey),
                                    t,
                                )
                                .await;
                                l3_bound.insert(pid.clone(), transport_id);
                                // A new generation of a bound link: its pump is
                                // attached; the route is route_link's answer.
                                l3_route.binding_changed();
                                log.say_folded(&format!(
                                    "  {} L3 peer {name} rebound to the live link",
                                    log.paint(Tone::Ok, log.glyph_ok())
                                ));
                            }
                        }
                        crate::link_manager::liveness::Liveness::Suspect
                        | crate::link_manager::liveness::Liveness::Down => {
                            conn.redial_pid(&pid).await;
                        }
                        _ => {}
                    }
                }
            }
        }
        #[cfg(feature = "mesh")]
        self.l3_rejudge().await;
        #[cfg(feature = "mesh")]
        self.l3_route_rejudge().await;
        #[cfg(feature = "mesh")]
        self.l3_serve_rejudge().await;
    }

    /// The router side: what this device serves follows the owner's grants
    /// that name it the router and the networks it is on
    /// ([`crate::mesh::route::served_prefixes`]), judged every few seconds
    /// from the published store snapshot. A change is carried out at once:
    /// forwarding for the new set (Linux), and a fresh announce on every
    /// link, so receivers judge the new routes now rather than at the next
    /// link. The announce also carries this device's networks and whether it
    /// can forward, for the owner choosing a router (never authority).
    #[cfg(feature = "mesh")]
    async fn l3_serve_rejudge(&mut self) {
        const EVERY: Duration = Duration::from_secs(3);
        let Some(l3) = self.mesh.l3.clone() else { return };
        if self.mesh.l3_serve.judged.is_some_and(|at| at.elapsed() < EVERY) {
            return;
        }
        let Some(self_key) = self.host.device_pubkey_bytes() else { return };
        let dir = self.host.config_dir();
        let Some(snap) = self.reads.access_cache.decision_snapshot(&dir) else { return };
        self.mesh.l3_serve.judged = Some(Instant::now());
        let now = self.host.now_secs();
        let granted = crate::access_gate::routes_on_in(&snap.store, &snap.local, &self_key, now);
        let networks = tunlion_lan::iface::lan_networks(&filament_transport::lan::interfaces());
        let on: Vec<tunlion_access::Prefix> =
            networks.iter().filter_map(|(c, _)| crate::access_gate::parse_prefix(c)).collect();
        let forwards = crate::mesh::route::can_forward(l3.is_userspace());
        let routes = crate::mesh::route::served_prefixes(&granted, &on, forwards);
        if !granted.is_empty() && !forwards && !self.mesh.l3_serve.said_cannot {
            self.mesh.l3_serve.said_cannot = true;
            self.log.say(&self.log.paint(
                Tone::Warn,
                "  a route grant names this device the router, but it cannot forward: that needs Linux with the kernel TUN (not the userspace overlay)",
            ));
        }
        let facts = filament_overlay::Facts {
            forwards,
            networks: networks.into_iter().map(|(cidr, iface)| filament_overlay::Network { cidr, iface }).collect(),
            cannot_forward: crate::mesh::route::forward_block(l3.is_userspace()).map(|b| b.code().to_string()),
        };
        if !l3.set_served(crate::mesh::route::Served { routes: routes.clone(), facts }) {
            return;
        }
        if routes != self.mesh.l3_serve.routes {
            let snat = self.host.settings_get_bool("route-snat");
            match self.ports.daemon.subnet_enable(IFNAME, &routes, snat) {
                Ok(()) if routes.is_empty() => self.log.say(&format!(
                    "  {} no longer carrying {} for peers",
                    self.log.paint(Tone::Ok, self.log.glyph_ok()),
                    self.mesh.l3_serve.routes.join(", ")
                )),
                Ok(()) => self.log.say(&format!(
                    "  {} carrying {} for peers{}",
                    self.log.paint(Tone::Ok, self.log.glyph_ok()),
                    routes.join(", "),
                    if snat { " (masqueraded)" } else { "" }
                )),
                // Loud: a router that cannot forward must not look like one
                // that can.
                Err(e) => self.log.say(&self.log.paint(Tone::Err, &format!("  cannot carry {}: {e}", routes.join(", ")))),
            }
            self.mesh.l3_serve.routes = routes;
        }
        let bind_theirs = self.fleet.bind_theirs.clone();
        let pids: Vec<String> = self.mesh.l3_verified.keys().cloned().collect();
        for pid in pids {
            let Some(t) = self.conn.transport_of(&pid) else { continue };
            let fps = link_fingerprints(&self.conn, &pid).await;
            if let Some(sign_cb) = signing_binding(&t, &pid, &bind_theirs, fps.as_ref()) {
                if let Some(ann) = l3.make_announce(&sign_cb) {
                    crate::recv::spawn_control_send(t.clone(), ann.to_json(), Some((&self.conn, &pid)));
                }
            }
        }
    }

    /// Subnet routes follow the owner's grants and this device's own networks
    /// while the router stays linked: a grant made, revoked or ended, or a
    /// move onto a network a route overlaps, changes what is installed now,
    /// not at the next announce (which a linked router never sends). Judged
    /// from the published store snapshot only, so the loop never waits for
    /// the store; with no snapshot it judges on a later tick. The decision is
    /// [`crate::mesh::decide_route`]'s, the one an announce gets; a claim no
    /// decision has seen (a replayed announce) is judged whatever the basis
    /// ([`crate::mesh::route::RouteBook::judge`]).
    #[cfg(feature = "mesh")]
    async fn l3_route_rejudge(&mut self) {
        let Some(l3) = self.mesh.l3.clone() else { return };
        if self.mesh.l3_claims.is_empty() {
            return;
        }
        let Some(self_key) = self.host.device_pubkey_bytes() else { return };
        let dir = self.host.config_dir();
        let Some(snap) = self.reads.access_cache.decision_snapshot(&dir) else { return };
        let now = self.host.now_secs();
        let connected = crate::mesh::route::connected_prefixes();
        let basis = crate::mesh::route::RouteBasis { revision: snap.revision, connected, kernel_routes: !l3.is_userspace(), epoch: now / 30 };
        let verified = &self.mesh.l3_verified;
        let changes = self.mesh.l3_claims.judge(
            basis,
            |pid| verified.contains_key(pid),
            |via, cidr| crate::access_gate::route_rank_in(&snap.store, &snap.local, &self_key, via, cidr, now),
        );
        for ch in changes {
            if let Some(set) = &ch.install {
                l3.set_peer_subnets(&ch.pid, &ch.transport, set).await;
            }
            super::store_done::say_route_news(self.log.as_ref(), &ch.who, &ch.news);
        }
    }

    /// The overlay admission judged again, both ways ([`l3_admission_judgement`]).
    /// An announce seen from a device that was no member then is taken when
    /// the store admits its sender now: one of the owner's devices, or paired
    /// with this one by an owner route grant (a device that just joined
    /// announces once, as the link comes up, before its membership or the
    /// grant reaches this device). A verified peer the store no longer admits
    /// (its route grant revoked or ended) is detached through the forget path
    /// (`remove_by_pid`), its announce kept so a later grant admits it again.
    /// The state decides, nothing is retried. Lock-free reads only.
    #[cfg(feature = "mesh")]
    async fn l3_rejudge(&mut self) {
        let access = &self.reads.access_cache;
        // The pairings are read only when a verified peer lost admission
        // (the store's pairing list is the one answer to "paired").
        let lost = self.mesh.l3_verified.values().any(|k| access.overlay_admission_now(k) != crate::access_gate::OverlayAdmission::Route);
        let (conn, pairings) = (&self.conn, if lost { self.host.pairings() } else { Vec::new() });
        let judged = l3_admission_judgement(
            &self.mesh.l3_seen,
            &self.mesh.l3_verified,
            &self.mesh.l3_rejudged,
            |k| access.overlay_admission_now(k),
            |pid| crate::recv::fleet::secret_is_pairing(&pairings, conn.link(pid).and_then(|l| l.pair_secret())),
        );
        for pid in judged.detach {
            self.mesh.l3_verified.remove(&pid);
            self.mesh.l3_rejudged.remove(&pid);
            if let Some(l3) = self.mesh.l3.as_ref() {
                l3.remove_by_pid(&pid).await;
                if let Some(ann) = self.mesh.l3_seen.get(&pid) {
                    l3.reopen_seq(&ann.pubkey, ann.seq).await;
                }
            }
            self.log.debug(&format!("  overlay route for {pid} withdrawn: this device no longer admits it"));
        }
        for (pid, ann) in judged.admit {
            self.mesh.l3_rejudged.insert(pid.clone(), ann.seq);
            let _ = self.on_l3_announce(pid, ann.to_json(), None).await;
        }
    }

    /// The exposed-ports reload (budget phase `expose-reload`).
    pub(in crate::recv::dispatch) async fn expose_reload(&mut self) {
        let RecvLoop {
            ref mut ports,
            ref mut loop_budget,
            run: RunArgs {
                daemon,
                ..
            },
            mesh: MeshState {
                ref l3,
                ref mut last_expose_tick,
                ..
            },
            ..
        } = *self;
        loop_budget.enter("expose-reload");
        if daemon && l3.is_some() && last_expose_tick.elapsed() >= Duration::from_secs(1) {
            *last_expose_tick = Instant::now();
            ports.servers.reload_expose().await;
        }
    }

    /// "Ask my phone": push this device's open asks to the phones that
    /// receive them, withdraws while an ask would have lived, and a phone's
    /// undelivered replies to their asker, over proven same-owner sibling
    /// links only (owner_ask/link.rs). Every 2 s; each frame again only after
    /// its own interval. Budget phase `owner-ask-push`.
    ///
    /// The loop only picks the links. Reading the ask book (a stat, its file
    /// lock, a read and an fsynced write when the linked set changed) and the
    /// sends run in one task off the loop (`spawn_owner_ask_push`); a tick
    /// while the last push still runs starts none.
    pub(in crate::recv::dispatch) fn owner_ask_push(&mut self) {
        self.loop_budget.enter("owner-ask-push");
        if !self.run.daemon {
            return;
        }
        if self.ticks.owner_ask_push.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        if !crate::owner_ask::link::push_tick() {
            return;
        }
        let dir = self.host.config_dir();
        if dir.as_os_str().is_empty() {
            return;
        }
        let links: Vec<([u8; 32], String, Arc<dyn Transport>)> = self
            .conn
            .links
            .iter()
            .filter(|(pid, l)| {
                self.fleet.fleet_verified.contains(*pid)
                    && l.fleet_admitted()
                    && self.conn.link_liveness(pid).answering()
            })
            .filter_map(|(pid, l)| {
                let device = crate::access_gate::peer_device_key(l)?;
                Some((device, pid.clone(), l.transport.clone()?))
            })
            .collect();
        if links.is_empty() {
            return;
        }
        self.ticks.owner_ask_push = Some(spawn_owner_ask_push(dir, links));
    }

    /// The C30 state ping on each link, off the loop (budget phase
    /// `state-ping`).
    pub(in crate::recv::dispatch) fn state_ping(&mut self) {
        let RecvLoop {
            ref mut conn,
            ref mut st,
            ref mut loop_budget,
            ticks: Ticks {
                ref mut last_state_ping,
                ref mut state_pings,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        let st = &mut **st;
        // C30 phase 3: state pings, each open link hears our transfer/away
        // truth every ~10s, so one-sided beliefs between PEERS can't persist.
        loop_budget.enter("state-ping");
        if last_state_ping.elapsed() >= Duration::from_secs(10) {
            *last_state_ping = Instant::now();
            state_pings.retain(|pid, _| conn.links.contains_key(pid));
            for (pid, l) in &conn.links {
                if let Some(t) = &l.transport {
                    let mut transfers = serde_json::Map::new();
                    for ((p0, _), inc) in &st.by_sid {
                        if p0 == pid {
                            transfers.insert(
                                inc.id.clone(),
                                json!(inc.received.load(Ordering::Relaxed)),
                            );
                        }
                    }
                    let msg = json!({
                        "type": "state", "v": 1,
                        "transfers": Value::Object(transfers),
                        "trusted": l.trusted,
                        "away": false,
                    });
                    spawn_state_ping(&mut *state_pings, pid, t.clone(), msg);
                }
            }
        }
    }
}

/// Reconcile the published endpoint status with liveness: a ready endpoint
/// that stopped is downgraded and remembered; once live again the exact ready
/// status (mode, native IPv4 address problem) returns. A status that was never
/// ready (startup failure or starting) is never promoted. Returns whether the
/// published status changed.
#[cfg(feature = "mesh")]
fn reconcile_l3_status(
    status: &mut L3Status,
    last_ready: &mut Option<L3Status>,
    live: bool,
    mode: &str,
) -> bool {
    if !live {
        if status.is_ready() {
            *last_ready = Some(std::mem::replace(
                status,
                L3Status::down(mode, "the L3 endpoint is not open"),
            ));
            true
        } else {
            false
        }
    } else if status.is_ready() {
        false
    } else if let Some(ready) = last_ready.take() {
        *status = ready;
        true
    } else {
        false
    }
}

/// The status an overlay publishes once it has started: its ready status,
/// put through [`reconcile_l3_status`] against the endpoint liveness overlay
/// health acts on, so an overlay that started without an endpoint reads down
/// and turns ready once the endpoint opens.
#[cfg(feature = "mesh")]
pub(in crate::recv::dispatch) fn l3_started_status(
    ready: L3Status,
    live: bool,
    last_ready: &mut Option<L3Status>,
) -> L3Status {
    let mode = ready.mode.clone();
    let mut status = ready;
    reconcile_l3_status(&mut status, last_ready, live, &mode);
    status
}

/// What the loop knows of one link when it decides whether to sync it.
pub(in crate::recv::dispatch) struct LinkSeen {
    pub pid: String,
    pub transport_id: u64,
    pub up: bool,
    pub peer_key: Option<[u8; 32]>,
}

/// THE decision that a link can sync: it is Up and its peer's device key is
/// known (whichever of the two came last, so a key proven after the channel
/// opened, or on a replacement link, loses nothing), and it has not been sent
/// a hello on this transport since the store last changed. One fingerprint
/// hello per link instance (pid and transport) and per store content
/// (`objects`, the store's object count: it only grows): an object written
/// here, or applied from one peer, reaches every other live link at once
/// instead of on the rotation of the periodic gossip, which is only the
/// backstop. `sent` is updated and forgets links that are gone. Pure over its
/// inputs.
pub(in crate::recv::dispatch) fn links_due_hello(
    links: &[LinkSeen],
    objects: u64,
    sent: &mut std::collections::HashMap<String, (u64, u64)>,
) -> Vec<(String, [u8; 32])> {
    sent.retain(|pid, _| links.iter().any(|l| &l.pid == pid));
    let mut due = Vec::new();
    for l in links {
        let Some(key) = l.peer_key.filter(|_| l.up) else { continue };
        if sent.get(&l.pid) == Some(&(l.transport_id, objects)) {
            continue;
        }
        sent.insert(l.pid.clone(), (l.transport_id, objects));
        due.push((l.pid.clone(), key));
    }
    due
}

#[cfg(all(test, feature = "mesh"))]
mod l3_status_tests {
    use super::*;

    /// An overlay that started without a live endpoint (the macOS helper
    /// refused the kernel open) is not ready: its status reads the same
    /// liveness overlay health acts on, and turns ready through the one
    /// decision once the endpoint opens. A live one is ready at once.
    #[test]
    fn a_started_overlay_without_an_endpoint_is_not_ready() {
        let ready = L3Status::ready("kernel");
        let mut last_ready = None;
        let started = l3_started_status(ready.clone(), false, &mut last_ready);
        assert!(!started.is_ready(), "no endpoint published ready: {started:?}");
        let mut status = started;
        assert!(reconcile_l3_status(&mut status, &mut last_ready, true, "kernel"));
        assert_eq!(status, ready, "the opened endpoint is ready");
        let mut none = None;
        assert_eq!(l3_started_status(ready.clone(), true, &mut none), ready);
        assert_eq!(none, None);
    }

    /// `l3_tick` changes the endpoint status through the one decision, not an
    /// ad hoc downgrade that cannot be reversed when the endpoint recovers.
    #[test]
    fn l3_tick_uses_the_status_decision() {
        let src = tunlion_source_scan::production(&tunlion_source_scan::source!("upkeep.rs"));
        let start = src.find("async fn l3_tick").expect("l3_tick");
        let tick = &src[start..];
        assert!(
            tick.contains("reconcile_l3_status("),
            "l3_tick must use reconcile_l3_status"
        );
        assert!(
            tick.contains("l3_last_ready"),
            "l3_tick must keep the last ready status"
        );
        assert_eq!(
            src.matches("L3Status::down(").count(),
            1,
            "only reconcile_l3_status may downgrade the endpoint status"
        );
    }

    #[test]
    fn a_repaired_endpoint_restores_its_ready_status_and_address_problem() {
        let ready = L3Status::ready("kernel")
            .with_v4_problem(Some("IPv4 198.18.194.149 not installed on tunlion0: x".into()));
        let mut status = ready.clone();
        let mut last_ready = None;
        assert!(!reconcile_l3_status(&mut status, &mut last_ready, true, "kernel"));
        assert_eq!(status, ready);

        assert!(reconcile_l3_status(&mut status, &mut last_ready, false, "kernel"));
        assert_eq!(status.state, "down");
        assert_eq!(status.mode, "kernel");
        assert!(status.reason.is_some());

        assert!(reconcile_l3_status(&mut status, &mut last_ready, true, "kernel"));
        assert_eq!(status, ready, "mode and native IPv4 address problem restored");
        assert!(!reconcile_l3_status(&mut status, &mut last_ready, true, "kernel"));
    }

    #[test]
    fn a_startup_failure_or_starting_status_is_never_promoted() {
        let down = L3Status::down("none", "no TUN");
        let mut status = down.clone();
        let mut last_ready = None;
        assert!(!reconcile_l3_status(&mut status, &mut last_ready, true, "kernel"));
        assert_eq!(status, down, "a startup failure stays down when live flips");

        let mut status = L3Status::starting("kernel");
        assert!(!reconcile_l3_status(&mut status, &mut last_ready, true, "kernel"));
        assert_eq!(status.state, "starting", "starting is not a previous ready");
    }
}


/// What the admission says now about the announces this device holds: the
/// seen, unverified ones it admits (judged again, once per sequence), and the
/// verified peers it no longer admits (`paired`: the link carries a pair
/// secret of its own, which admits it whatever the store says). Pure.
#[cfg(feature = "mesh")]
pub(super) struct L3Judgement {
    pub admit: Vec<(String, Announce)>,
    pub detach: Vec<String>,
}

#[cfg(feature = "mesh")]
pub(super) fn l3_admission_judgement(
    seen: &HashMap<String, Announce>,
    verified: &HashMap<String, [u8; 32]>,
    rejudged: &HashMap<String, u64>,
    admission: impl Fn(&[u8; 32]) -> crate::access_gate::OverlayAdmission,
    paired: impl Fn(&str) -> bool,
) -> L3Judgement {
    use crate::access_gate::OverlayAdmission::Route;
    let admit = seen
        .iter()
        .filter(|(pid, ann)| !verified.contains_key(*pid) && rejudged.get(*pid) != Some(&ann.seq) && admission(&ann.pubkey) == Route)
        .map(|(p, a)| (p.clone(), a.clone()))
        .collect();
    let mut detach: Vec<String> =
        verified.iter().filter(|(pid, key)| admission(key) != Route && !paired(pid)).map(|(p, _)| p.clone()).collect();
    detach.sort();
    L3Judgement { admit, detach }
}

#[cfg(all(test, feature = "mesh"))]
mod l3_admission_tests {
    use super::*;
    use crate::access_gate::OverlayAdmission::{MemberNoRoute, NotMember, Route};

    /// Admission is judged both ways: a verified peer the store no longer
    /// admits (its route grant revoked, a key member with no other standing)
    /// is detached, unless its link carries a pair secret; one still admitted
    /// stays. An unverified announce the store now admits is judged again.
    #[test]
    fn a_verified_peer_that_loses_admission_is_detached_unless_paired() {
        let verified: HashMap<String, [u8; 32]> =
            [("granted".to_string(), [1; 32]), ("revoked".to_string(), [2; 32]), ("paired".to_string(), [3; 32]), ("gone".to_string(), [4; 32])].into();
        let admission = |k: &[u8; 32]| match k[0] {
            1 => Route,
            4 => NotMember,
            _ => MemberNoRoute,
        };
        let j = l3_admission_judgement(&HashMap::new(), &verified, &HashMap::new(), admission, |pid| pid == "paired");
        let mut detach = j.detach.clone();
        detach.sort();
        assert_eq!(detach, vec!["gone".to_string(), "revoked".to_string()]);
        assert!(j.admit.is_empty());
    }
}

#[cfg(test)]
mod link_sync_tests {
    use super::*;

    fn link(pid: &str, transport_id: u64, up: bool, key: Option<u8>) -> LinkSeen {
        LinkSeen { pid: pid.into(), transport_id, up, peer_key: key.map(|k| [k; 32]) }
    }

    /// A link that opened before its peer's key was known syncs the moment the
    /// key is known, with no second channel-ready needed; and only once.
    #[test]
    fn a_link_syncs_when_its_key_is_known_whichever_came_last_and_once() {
        let mut sent = Default::default();
        assert!(links_due_hello(&[link("p", 1, true, None)], 1, &mut sent).is_empty(), "no key yet");
        let due = links_due_hello(&[link("p", 1, true, Some(7))], 1, &mut sent);
        assert_eq!(due, vec![("p".to_string(), [7; 32])]);
        assert!(links_due_hello(&[link("p", 1, true, Some(7))], 1, &mut sent).is_empty(), "once per link instance");
        // A link that is not Up yet waits for it.
        let mut sent = Default::default();
        assert!(links_due_hello(&[link("q", 1, false, Some(7))], 1, &mut sent).is_empty());
        assert_eq!(links_due_hello(&[link("q", 1, true, Some(7))], 1, &mut sent).len(), 1);
    }

    /// A link that has synced is told again when the store gains an object
    /// (one written here, or applied from another peer), and only then: a
    /// group member's admission recorded by the owner reached the group's
    /// other members only on the periodic gossip's rotation, 21 to 158 s
    /// later (mesh-matrix fuzz, seed 1943).
    #[test]
    fn a_synced_link_is_told_again_when_the_store_gains_an_object() {
        let mut sent = Default::default();
        let links = [link("p", 1, true, Some(7)), link("q", 1, true, Some(8))];
        assert_eq!(links_due_hello(&links, 5, &mut sent).len(), 2);
        assert!(links_due_hello(&links, 5, &mut sent).is_empty(), "nothing new");
        assert_eq!(links_due_hello(&links, 6, &mut sent).len(), 2, "one object more: every live link");
        assert!(links_due_hello(&links, 6, &mut sent).is_empty());
    }

    /// A replacement transport on the same pid is a new link instance: it is
    /// sent its own hello. A link that went away is forgotten.
    #[test]
    fn a_replacement_link_is_a_new_instance_and_a_gone_link_is_forgotten() {
        let mut sent = Default::default();
        assert_eq!(links_due_hello(&[link("p", 1, true, Some(7))], 1, &mut sent).len(), 1);
        assert_eq!(links_due_hello(&[link("p", 2, true, Some(7))], 1, &mut sent).len(), 1, "new transport");
        assert!(links_due_hello(&[], 1, &mut sent).is_empty());
        assert!(sent.is_empty());
        assert_eq!(links_due_hello(&[link("p", 2, true, Some(7))], 1, &mut sent).len(), 1, "back again");
    }
}
