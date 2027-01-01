//! Control-socket requests from sibling processes: the request the wait
//! woke for, and the ones whose store read came back.

use super::*;

impl RecvLoop<'_> {
    /// A request on the control socket, handled as the wait returned it.
    pub(in crate::recv::dispatch) async fn ctl_request(&mut self, req: Option<Req>) {
        let RecvLoop {
            ref log,
            ref cleanup,
            ref host,
            ref loop_facts,
            ref mut ports,
            ref mut conn,
            ref mut sio,
            ref mut sess,
            ref tx,
            ref mut loop_budget,
            ref mut l2_enabled,
            ref mut l2_muxes,
            ref sync_tasks,
            ref fleet,
            run: RunArgs {
                server,
                ref mut dir,
                relay,
                ref mut shell_user,
                no_proxy_fallback,
                ref my_uid,
                ..
            },
            revoke: Revocation {
                ref mut revocation_sweep_now,
                ref mut revocation_waiters,
                ..
            },
            reads: StoreReads {
                ref priority_lane,
                ref read_lane,
                ref access_cache,
                ref mut read_seqs,
                ref mut held,
                ref mut ctl_reads,
                ref mut ctl_view,
                ref mut read_losses,
                ref mut lane_watch,
                ref priority_watch,
                ref store_lane,
                ref store_watch,
                ..
            },
            mesh: MeshState {
                ref l3,
                #[cfg(feature = "mesh")]
                ref l3_verified,
                #[cfg(feature = "mesh")]
                ref l3_claims,
                ref mut l3_status_json,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        if let Some(req) = req {
            loop_budget.enter("ctl");
            loop_budget.event(req.kind.kind());
            // Bootstrap defers its reply (awaits the peer's ack via this
            // loop), so it can't go through the inline handle_warm_req; it
            // stashes the socket in pending_bootstrap instead.
            {
                // `tunlion set` live-reconfigure: re-read the changed key
                // into this loop's live state, then report whether it took
                // without a restart. Handled here (we own dir/policy/sess).
                let lockdown_value = match &req.kind {
                    ReqKind::Reconfigure { key, value: Some(v), .. } if key == "lockdown" => Some(v.clone()),
                    _ => None,
                };
                if matches!(&req.kind, ReqKind::Reconfigure { key, .. } if key == "lockdown-challenge" || key == "lockdown-challenge-ask") {
                    // A fresh, single-use challenge for the owner's approval
                    // to turn lockdown off, bound to this device. One asked
                    // of the owner's phone lives as long as the ask (D4).
                    let for_ask = matches!(&req.kind, ReqKind::Reconfigure { key, .. } if key == "lockdown-challenge-ask");
                    let nonce = if for_ask {
                        crate::access_gate::new_lockdown_challenge_for_ask()
                    } else {
                        crate::access_gate::new_lockdown_challenge()
                    }
                    .map(hex::encode);
                    let device = host.device_pubkey_bytes().map(hex::encode);
                    req.reply(&json!({ "ok": true, "live": true, "nonce": nonce, "device": device })).await;
                } else if let Some(value) = lockdown_value {
                    // Act on the value sent, never on a re-read of the file a
                    // session could still edit: on, every served session ends
                    // before this answers, so none from before lockdown is
                    // left to turn it off.
                    // Every served session (shells attached or detached, exec,
                    // forwarded streams, temporary access) wakes and closes
                    // itself with the lockdown reason; syncs are stopped here.
                    if value == "on" {
                        crate::access_gate::set_lockdown(true);
                        // Every process a served session started, found while
                        // its parents still live, then ended once the sessions
                        // have closed with the lockdown reason (served_procs).
                        let tree = crate::served_procs::sweep_targets();
                        sync_tasks.stop_sync_tasks(log.as_ref()).await;
                        let left = crate::access_gate::lock_down_now(std::time::Duration::from_millis(2500)).await;
                        let killed = crate::served_procs::kill(&tree);
                        log.say(&format!(
                            "lockdown on: {left} served session(s) still closing; ended {killed} process(es) they started"
                        ));
                        crate::lockdown_remote::send_state(conn, &fleet.fleet_verified).await;
                        req.reply(&json!({ "ok": true, "live": true, "left": left })).await;
                    } else {
                        // Off only with the owner's approval: a person's
                        // signature over a challenge this daemon issued.
                        let approval = match &req.kind {
                            ReqKind::Reconfigure { approval, .. } => approval.clone(),
                            _ => None,
                        };
                        match host.approve_lockdown_off(approval.as_ref(), None) {
                            Ok(()) => {
                                log.say("lockdown off: approved by the owner");
                                crate::lockdown_remote::send_state(conn, &fleet.fleet_verified).await;
                                req.reply(&json!({ "ok": true, "live": true })).await;
                            }
                            Err(why) => {
                                log.say(&format!("lockdown stays on: {why}"));
                                req.reply(&json!({ "ok": true, "live": true, "refused": why })).await;
                            }
                        }
                    }
                } else if let ReqKind::Reconfigure { .. } = &req.kind {
                    // The CLI wrote the config in its own process: the loop's
                    // facts are rebuilt (off the loop) before the key is
                    // applied and the request answered (`ReconfigureSynced`).
                    // Its write is a change now (the watcher may not know yet).
                    crate::state_watch::changed_all();
                    let facts = loop_facts.clone();
                    priority_lane.write("reconfigure sync", move || {
                        facts.refresh();
                        StoreDone::ReconfigureSynced { req }
                    });
                } else if matches!(&req.kind, ReqKind::RevocationSync) {
                    // `devices forget` / `revoke`: apply the store NOW.
                    // Parked, and answered by the sweep whose store
                    // read is queued after this request (the devices
                    // scan below), so the reply means it is done.
                    *revocation_sweep_now = true;
                    revocation_waiters.push(req);
                } else if matches!(&req.kind, ReqKind::AccessSync) {
                    let config_dir = host.config_dir();
                    let self_key = host.device_pubkey_bytes();
                    let host_now = host.now_secs();
                    let mut connected: Vec<(String, [u8; 32])> = Vec::new();
                    for (pid, l) in &conn.links {
                        if !crate::conn::access_sync_carries(conn.link_liveness(pid)) {
                            continue;
                        }
                        let dk = crate::access_gate::peer_device_key(l);
                        if let Some(dk) = dk {
                            connected.push((pid.clone(), dk));
                        }
                    }
                    let cache = access_cache.clone();
                    let facts = loop_facts.clone();
                    priority_lane.write("access sync", move || {
                        // The change the caller made is in the store: the
                        // loop's facts hold it before this request is answered.
                        facts.refresh();
                        if config_dir.as_os_str().is_empty()
                            || !crate::access_store::PersistentAccessStore::exists(&config_dir)
                        {
                            cache.publish_no_store();
                            return StoreDone::AccessSynced {
                                req,
                                newly_cut_devices: Vec::new(),
                                gossip_messages: Vec::new(),
                                authkey_channels: std::collections::BTreeSet::new(),
                                mesh_channel: None,
                                lapsed_devices: Vec::new(),
                            };
                        }
                        match cache.with_store(&config_dir, |ps| {
                            let now = host_now;
                            let newly_cut_devices =
                                cache.publish_read(ps.store(), ps.local_state(), ps.revision(), self_key.as_ref(), now);
                            let live: Vec<(String, [u8; 32])> = connected
                                .iter()
                                .filter(|(_, k)| !newly_cut_devices.contains(k))
                                .cloned()
                                .collect();
                            // Asking each peer for its own fingerprint: the
                            // reply to this request waits for them.
                            let gossip_messages =
                                crate::access_store::build_gossip_fingerprints_asking(
                                    ps,
                                    self_key,
                                    &live,
                                    now,
                                );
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
                            let candidate_keys: Vec<[u8; 32]> =
                                connected.iter().map(|(_, k)| *k).collect();
                            let lapsed_devices = crate::authkey_access::lapsed_key_joined_devices(
                                ps.store(),
                                self_key.as_ref(),
                                ps.local_state(),
                                &candidate_keys,
                                now,
                            );
                            Ok((
                                newly_cut_devices,
                                gossip_messages,
                                ak_chans,
                                mesh_ch,
                                lapsed_devices,
                            ))
                        }) {
                            Ok((
                                newly_cut_devices,
                                gossip_messages,
                                authkey_channels,
                                mesh_channel,
                                lapsed_devices,
                            )) => {
                                StoreDone::AccessSynced {
                                    req,
                                    newly_cut_devices,
                                    gossip_messages,
                                    authkey_channels,
                                    mesh_channel,
                                    lapsed_devices,
                                }
                            }
                            Err(_) => {
                                cache.publish_unreadable();
                                StoreDone::AccessSynced {
                                    req,
                                    newly_cut_devices: Vec::new(),
                                    gossip_messages: Vec::new(),
                                    authkey_channels: std::collections::BTreeSet::new(),
                                    mesh_channel: None,
                                    lapsed_devices: Vec::new(),
                                }
                            }
                        }
                    });
                } else if matches!(&req.kind, ReqKind::Depart) {
                    // `down` on an ephemeral device: tell the owner it
                    // is leaving over the links held here, so the owner
                    // removes it now instead of at the end of its
                    // offline budget. Bounded per link.
                    let mut told = 0usize;
                    let mut depart_frames = Vec::new();
                    if let Some(frame) = ports.identity.ephemeral_depart_frame() {
                        depart_frames.push(frame);
                    }
                    let config_dir = host.config_dir();
                    if !config_dir.as_os_str().is_empty()
                        && crate::access_store::PersistentAccessStore::exists(&config_dir)
                    {
                        if let Some(self_key) = host.device_pubkey_bytes() {
                            let now = host.now_secs();
                            let is_eph = match access_cache.decision_snapshot(&config_dir) {
                                Some(snap) => crate::authkey_access::is_self_ephemeral_key_joined(
                                    &snap.store,
                                    &self_key,
                                    &snap.local,
                                    now,
                                ),
                                None => access_cache
                                    .with_store_within(&config_dir, crate::access_store::DECISION_WAIT, |ps| {
                                        Ok(crate::authkey_access::is_self_ephemeral_key_joined(
                                            ps.store(),
                                            &self_key,
                                            ps.local_state(),
                                            now,
                                        ))
                                    })
                                    .unwrap_or(false),
                            };
                            if is_eph {
                                depart_frames.push(crate::authkey_access::build_depart_msg(
                                    &self_key,
                                    now,
                                    |m| host.device_sign_bytes(m).map(|s| s.to_vec()).unwrap_or_default(),
                                ));
                            }
                        }
                    }
                    for frame in &depart_frames {
                        for (pid, l) in &conn.links {
                            if !conn.link_liveness(pid).answering() {
                                continue;
                            }
                            let Some(t) = l.transport.as_ref() else {
                                continue;
                            };
                            let sent = tokio::time::timeout(Duration::from_secs(2), async {
                                let ok = t.send_control(frame).await.is_ok();
                                let _ = t.flush().await;
                                ok
                            })
                            .await
                            .unwrap_or(false);
                            told += usize::from(sent);
                        }
                    }
                    req.reply(&json!({ "ok": true, "told": told })).await;
                } else if matches!(&req.kind, ReqKind::Wake) {
                    // The loop runs its top-level arm gate this same iteration,
                    // and the overlay re-checks its owned OS state now.
                    if let Some(m) = l3.as_ref() {
                        m.check_overlay();
                    }
                    req.reply(&json!({ "ok": true })).await;
                } else if matches!(&req.kind, ReqKind::L3State) {
                    // `addr`/`devices --json`/`expose`: report the LIVE
                    // endpoint, never a derived address that cannot bind.
                    // With the inbound gate's drops per peer and reason.
                    let mut state = l3_status_json.clone();
                    if let (Some(o), Some(m)) = (state.as_object_mut(), l3.as_ref()) {
                        o.insert("access".into(), m.access_report());
                        o.insert("datagrams".into(), m.datagram_report());
                    }
                    // What each verified peer advertises (its signed
                    // announce) and what of it is installed here: the
                    // devices view shows a router's networks from this.
                    #[cfg(feature = "mesh")]
                    if let Some(o) = state.as_object_mut() {
                        // Each router by the one naming rule
                        // (`device_name::router_names`), never its overlay
                        // label: the person picks an exit node by this name.
                        let snap = access_cache.decision_snapshot(&host.config_dir());
                        let me = host.device_pubkey_bytes();
                        let now = host.now_secs();
                        let given = snap
                            .as_ref()
                            .map(|s| crate::access_store::owner_given_names(&s.store, me.as_ref(), &s.local, now))
                            .unwrap_or_default();
                        let facts: Vec<([u8; 32], Option<String>, Option<String>, bool)> = l3_claims
                            .entries()
                            .map(|(pid, c)| {
                                let link = conn.link(pid);
                                (
                                    c.via,
                                    link.and_then(|l| l.verified_name.clone()),
                                    link.map(|l| l.name.clone()).filter(|n| !n.is_empty()),
                                    !access_cache.owner_device_now(&c.via),
                                )
                            })
                            .collect();
                        let names = crate::device_name::router_names(&facts, &given);
                        let name_of = |via: &[u8; 32]| names.get(via).cloned().unwrap_or_else(|| crate::device_ref::short_key(via));
                        let routes: Vec<Value> = l3_claims
                            .claims()
                            .map(|c| {
                                json!({
                                    "key": hex::encode(c.via),
                                    "name": name_of(&c.via),
                                    "advertised": c.advertised,
                                    "installed": c.last.accepted,
                                    // Each network with the core's exit rule
                                    // on it: clients read `exit`, never the text.
                                    "networks": c.facts.networks.iter().map(|n| json!({
                                        "cidr": n.cidr, "iface": n.iface, "exit": crate::access_gate::is_exit_cidr(&n.cidr),
                                    })).collect::<Vec<_>>(),
                                    "forwards": c.facts.forwards,
                                })
                            })
                            .collect();
                        o.insert("routes".into(), Value::Array(routes));
                        // The exit node: the routers whose exit route is
                        // accepted, and the one in use: only while its routes
                        // are installed (`Exits::in_use`), never the choice.
                        if let Some(m) = l3.as_ref() {
                            let exits = m.exits();
                            // And the routers an exit grant names for this
                            // device that cannot carry it, with the router's
                            // own reason (`mesh::route::unusable_exits`).
                            let rank = |via: &[u8; 32]| match (&snap, &me) {
                                (Some(s), Some(me)) => ["0.0.0.0/0", "::/0"]
                                    .iter()
                                    .map(|d| crate::access_gate::route_rank_in(&s.store, &s.local, me, via, d, now))
                                    .max()
                                    .unwrap_or(0),
                                _ => 0,
                            };
                            // This device's own block first: on the userspace
                            // overlay no exit route installs here at all.
                            let here = m.is_userspace().then_some(crate::mesh::route::ForwardBlock::Userspace);
                            let rows: Vec<(String, u8, bool, &filament_overlay::Facts)> = l3_claims
                                .claims()
                                .map(|c| {
                                    let advertises = c.advertised.iter().any(|a| crate::access_gate::is_exit_cidr(a));
                                    (name_of(&c.via), rank(&c.via), advertises, &c.facts)
                                })
                                .collect();
                            let unusable = crate::mesh::route::unusable_exits(
                                rows.iter().map(|(n, r, a, f)| (n.as_str(), *r, *a, *f)),
                                here,
                            );
                            let unusable: Vec<Value> = unusable.iter().map(|u| json!({ "router": u.router, "why": u.why })).collect();
                            // The exit values (`allowed`, `inUse`: what
                            // `set exit-node` stores, the overlay label) with
                            // the name each is shown by.
                            let labels: serde_json::Map<String, Value> = l3_claims
                                .entries()
                                .map(|(pid, c)| {
                                    let proved = conn.link(pid).and_then(|l| l.verified_name.clone());
                                    (crate::mesh::l3_peer_name(proved.as_deref(), &c.via), Value::String(name_of(&c.via)))
                                })
                                .collect();
                            o.insert("exits".into(), json!({ "allowed": exits.allowed, "inUse": exits.in_use, "unusable": unusable, "labels": labels }));
                        }
                    }
                    req.reply(&json!({ "ok": true, "l3": state })).await;
                } else if matches!(&req.kind, ReqKind::ReloadExpose) {
                    // `tunlion expose`/`unexpose`: reconcile overlay
                    // listeners from expose.json. live:true only if L3 is up.
                    let (live, count): (bool, usize) = if let Some(m) = l3.as_ref() {
                        // The gate first: an exposed port is a published service.
                        m.refresh_access().await;
                        (true, ports.servers.reload_expose().await)
                    } else {
                        (false, 0)
                    };
                    req.reply(&json!({ "ok": true, "live": live, "count": count })).await;
                } else if matches!(&req.kind, ReqKind::Reload) {
                    // `tunlion update` reload: only safe when a supervisor
                    // will bring us back (systemd sets INVOCATION_ID). Reply
                    // FIRST (the shutdown closes the ctl socket), then take the
                    // SAME graceful path SIGTERM does - which cleanly closes the
                    // QUIC links so peers re-establish and L3 recovers - by
                    // raising SIGTERM on ourselves. systemd's Restart=always
                    // then starts the new binary with fresh ambient caps: no
                    // manual restart, no sudo. Unsupervised, we decline (exiting
                    // would just leave the node down).
                    let supervised = ports.env.supervised;
                    req.reply(&json!({ "ok": true, "reloading": supervised })).await;
                    if supervised {
                        log.say("tunlion: reloading onto the updated binary (graceful restart)");
                        ports.daemon.request_reload();
                    }
                } else if matches!(&req.kind, ReqKind::Dial { .. }) {
                    // Overlay dial (proxy device fallback): resolve the peer
                    // to its VERIFIED overlay address ourselves, dial it over
                    // L3, and bridge the ctl socket to it. Spawned so the
                    // long-lived splice never blocks the event loop.
                    #[cfg(feature = "mesh")]
                    if let ReqKind::Dial { peer, port } = &req.kind {
                        let (peer, port) = (peer.clone(), *port);
                        // Resolve the name to ONE verified overlay key: a name
                        // the link proved, or a key prefix. A name a peer chose
                        // for its own presence never resolves.
                        let verified: Vec<(Option<String>, [u8; 32])> = l3_verified
                            .iter()
                            .map(|(pid, k)| {
                                (conn.link(pid).and_then(|l| l.verified_name.clone()), *k)
                            })
                            .collect();
                        let target = crate::mesh::resolve_dial_peer(&peer, &verified);
                        match l3.as_ref() {
                            Some(m) => {
                                let m = m.clone();
                                tokio::spawn(async move {
                                    // A key prefix resolves to its verified peer; any other
                                    // name resolves as the OS and `addr` resolve it, through
                                    // the served zone, whose labels are the owner-signed
                                    // names (a device an owner enrolled has no pairing
                                    // record to prove one).
                                    let addr = match target {
                                        Some(key) => Some(filament_overlay::addr_from_pubkey(&key)),
                                        None => m.addr_of(&peer).await,
                                    };
                                    let Some(addr) = addr else {
                                        req.reject("unknown or ambiguous overlay peer").await;
                                        return;
                                    };
                                    // BOUNDED. A port the peer did not expose can
                                    // black-hole the SYN, and an unbounded dial held
                                    // the proxy's client with no reply at all.
                                    let t0 = filament_transport::clock::Instant::now();
                                    match tokio::time::timeout(OVERLAY_DIAL_BOUND, m.dial(addr, port)).await {
                                        Ok(Ok(mut stream)) => {
                                            // An exposed port's overlay listener completes
                                            // the handshake before `expose` dials what is
                                            // behind it, so a connect is not an answer.
                                            // Settle first: the peer closing at once means
                                            // nothing listens there (SOCKS 0x05), and the
                                            // proxy must not say "granted" and then hold.
                                            let window = overlay_settle_window(t0.elapsed());
                                            let mut first = vec![0u8; 16 * 1024];
                                            let got = match tokio::time::timeout(window, tokio::io::AsyncReadExt::read(&mut stream, &mut first)).await {
                                                Ok(Ok(0)) | Ok(Err(_)) => {
                                                    req.reject(OVERLAY_TARGET_CLOSED).await;
                                                    return;
                                                }
                                                Ok(Ok(n)) => n,
                                                Err(_) => 0,
                                            };
                                            let mut sock = req.accept().await;
                                            if got > 0 && tokio::io::AsyncWriteExt::write_all(&mut sock, &first[..got]).await.is_err() {
                                                return;
                                            }
                                            let _ = tokio::io::copy_bidirectional(&mut sock, &mut stream).await;
                                        }
                                        Ok(Err(e)) => req.reject(&format!("overlay dial failed: {e}")).await,
                                        Err(_) => req.reject(OVERLAY_DIAL_TIMED_OUT).await,
                                    }
                                });
                            }
                            None => req.reject("L3 overlay is not up").await,
                        }
                    }
                    #[cfg(not(feature = "mesh"))]
                    req.reject("L3 overlay not supported on this build").await;
                } else if matches!(&req.kind, ReqKind::Bootstrap { .. }) {
                    ports.daemon.warm_bootstrap(&conn, &tx, req).await;
                } else if matches!(&req.kind, ReqKind::Mount { .. }) {
                    ports.daemon.mount(req, &server, relay).await;
                } else if matches!(&req.kind, ReqKind::Unmount { .. }) {
                    ports.daemon.unmount(req).await;
                } else if matches!(&req.kind, ReqKind::ListMounts) {
                    ports.daemon.list_mounts(req).await;
                } else if matches!(&req.kind, ReqKind::MountHealth { .. }) {
                    ports.daemon.mount_health(req).await;
                } else if matches!(&req.kind, ReqKind::CapStatus) {
                    req.reply(&json!({
                        "ok": true,
                        "loop_tick": cleanup.watchdog.tick_count(),
                        // The signaling link as the serving loop sees it, so
                        // `status` and `doctor` can tell a daemon that answers
                        // here but is off the server (or keeps dropping) from a
                        // healthy one. The host reports it; null means it has
                        // no signaling link to describe.
                        "signaling": host.signaling_snapshot(),
                        // The UDP port direct connections use, asked for and
                        // held (`direct::port`); `doctor` names it.
                        "direct_port": filament_transport::direct::port::report(&conn.transport_context),
                        // The read lane (held_reads.rs): a read that
                        // has not come back, or keeps failing, stalls
                        // held events, warm-link requests and the
                        // devices scan; `status` and `doctor` say so.
                        "read_lane": held_reads::lane_health(
                            &lane_watch,
                            read_lane.running_for(),
                            &read_losses,
                            held.len(),
                        ),
                        // The priority lane (identity proofs, access
                        // changes, rosters): a job that has not come back
                        // holds every link's proof and every cut.
                        "priority_lane": priority_watch.health(priority_lane.running_for()),
                        // The store lane (access gossip, LAN, fleet index,
                        // auth-key and history writes): the job running now,
                        // by name, and whether it is stuck.
                        "store_lane": store_watch.health(store_lane.running_for()),
                        // Every daemon flag, so `up` over this daemon can
                        // tell whether the flags it was given are already in
                        // effect.
                        "launch": host.launch_report(
                            server,
                            &dir,
                            relay,
                            shell_user.as_deref(),
                            no_proxy_fallback,
                        ),
                    })).await;
                } else if matches!(&req.kind, ReqKind::ListWarm) {
                    ports.daemon.list_warm(req, &conn).await;
                } else if matches!(&req.kind, ReqKind::FleetRendezvous { .. }) {
                    // Resolves the sibling's link against the store:
                    // served off a read made after it arrived
                    // (broker_fleet_rendezvous).
                    ctl_reads.push(req);
                    start_ctl_read(&mut *ctl_reads, &mut *read_seqs, &read_lane, &host, &read_losses.ctl);
                } else if matches!(&req.kind, ReqKind::ListPending) {
                    let mut requests = host.requests_load();
                    host.requests_expire(&mut requests);
                    req.reply(&json!({
                        "ok": true,
                        "requests": requests,
                    })).await;
                } else if let ReqKind::ApproveRequest { id, allow, expires } = &req.kind {
                    let id = *id;
                    let allow = allow.clone();
                    let expires = *expires;
                    let mut requests = host.requests_load();
                    host.requests_expire(&mut requests);
                    if let Some(r) = requests.iter_mut().find(|r| r.id == id && crate::consent::approvable_status(&r.status)) {
                        let peer = r.peer.clone();
                        let cap = r.capability.clone();
                        if let Some(bar) = host.request_bar(&peer, r.device_key().as_ref()) {
                            // The gate refuses this device whatever is
                            // granted; never record an approval for it.
                            r.status = REQUEST_WITHDRAWN.to_string();
                            host.requests_save(&requests);
                            req.reject(&crate::consent::request_bar_refusal(id, &peer, bar)).await;
                        } else if cap != allow {
                            req.reject(&format!("request {id} is for '{cap}', not '{allow}'")).await;
                        } else if expires.is_some_and(|e| e <= filament_id::now_secs()) {
                            req.reject("grant expiry must be in the future").await;
                        } else {
                            // The approval is a grant on this device, signed by
                            // this device, to the AUTHENTICATED key the request
                            // recorded when it was filed. The name is only what
                            // the owner was shown; it is never resolved again.
                            let now = filament_id::now_secs();
                            let subject = r.device_key();
                            let verb = crate::access_gate::verb_of_request(&cap);
                            let cache = conn.access_cache().clone();
                            match (subject, verb) {
                                (Some(subject), Some(verb)) => {
                                    let held = crate::access_gate::held_until(host.as_ref(), &cache, subject, verb);
                                    if let crate::consent::ApprovalEnd2::Unchanged(held) =
                                        crate::consent::approval_end_opt(held, expires)
                                    {
                                        // An approval only widens: what the device holds
                                        // already lasts at least as long. Nothing is written.
                                        r.status = "approved".to_string();
                                        r.granted_at = Some(now);
                                        host.requests_save(&requests);
                                        log.say(&crate::consent::approval_log_line(&peer, &cap, expires, Some(held), now));
                                        req.reply(&json!({ "ok": true, "id": id, "peer": peer, "capability": cap, "expires": held, "unchanged": true })).await;
                                    } else if let Err(e) = crate::access_gate::grant_here(host.as_ref(), &cache, subject, verb, expires) {
                                        req.reject(&format!("grant failed: {e}")).await;
                                    } else {
                                        r.status = "approved".to_string();
                                        r.granted_at = Some(now);
                                        host.requests_save(&requests);
                                        log.say(&crate::consent::approval_log_line(&peer, &cap, expires, None, now));
                                        req.reply(&json!({ "ok": true, "id": id, "peer": peer, "capability": cap, "expires": expires })).await;
                                    }
                                }
                                (None, _) => req.reject(&format!("grant failed: request {id} recorded no authenticated device key; '{peer}' must ask again")).await,
                                (_, None) => req.reject(&format!("grant failed: '{cap}' is not something a device can be granted")).await,
                            }
                        }
                    } else {
                        req.reject(&format!("request {id} not found or not pending")).await;
                    }
                } else if let ReqKind::DenyRequest { id } = &req.kind {
                    let id = *id;
                    let mut requests = host.requests_load();
                    host.requests_expire(&mut requests);
                    if let Some(r) = requests.iter_mut().find(|r| r.id == id && r.status == "pending") {
                        r.status = "denied".to_string();
                        host.requests_save(&requests);
                        req.reply(&json!({ "ok": true, "id": id })).await;
                    } else {
                        req.reject(&format!("request {id} not found or not pending")).await;
                    }
                } else {
                    // Auto-warm: feed LRU for pty and exec sessions
                    // (bounded, no leak). An exec is exactly the kind of
                    // short, repeated use that should keep one link warm
                    // for the next one; the warm-hold machine owns the
                    // per-peer cap and the dial policy, not each CLI.
                    if let ReqKind::Pty { peer, .. } | ReqKind::Exec { peer, .. } | ReqKind::SendLink { peer, .. } | ReqKind::Stream { peer, .. } = &req.kind {
                        conn.note_warm_use(peer);
                    }
                    // Served now, on the pass it arrived, against the
                    // store as the loop's facts hold it (the warm-link
                    // resolver reads the device store): the view is read
                    // from the facts once per generation of them, and the
                    // facts hold any change another process told the
                    // daemon about before that process returned.
                    let generation = loop_facts.generation();
                    let view = match ctl_view.as_ref() {
                        Some((at, view)) if *at == generation => view.clone(),
                        _ => {
                            let view = Arc::new(crate::conn::StoreView::read(host.as_ref()));
                            *ctl_view = Some((generation, view.clone()));
                            view
                        }
                    };
                    let _view = conn.scope_store_view(Some(view));
                    if let ReqKind::FleetRendezvous { name } = req.kind.clone() {
                        broker_fleet_rendezvous(&conn, &fleet.fleet_verified, log.as_ref(), name, req).await;
                    } else {
                        ports.daemon.warm_req(&conn, &mut *l2_muxes, &tx, req).await;
                    }
                }
            }
        }
    }

    /// Warm-link requests whose store read came back (budget phase `ctl-ready`).
    pub(in crate::recv::dispatch) async fn ctl_ready(&mut self) {
        let RecvLoop {
            ref log,
            ref host,
            ref mut ports,
            ref mut conn,
            ref tx,
            ref mut devices,
            ref mut loop_budget,
            ref mut l2_muxes,
            fleet: FleetLinks {
                ref mut fleet_verified,
                ..
            },
            revoke: Revocation {
                ref revocation_reads,
                ..
            },
            reads: StoreReads {
                ref read_lane,
                ref priority_lane,
                ref mut read_seqs,
                ref mut held,
                ref mut ctl_reads,
                ref mut read_losses,
                ref mut lane_watch,
                ref mut priority_watch,
                ref store_lane,
                ref mut store_watch,
                ..
            },
            ..
        } = *self;
        let conn = &mut **conn;
        // Settle sweep: re-drive parked shell-class opens whose link proved
        // since parking (same link AND same device key, else the proof is
        // for someone else), deny those past their settle bound. Zero cost
        // when nothing is parked. Re-drive calls the same handler the live
        // path uses, which re-gathers everything fresh -- a revoke during
        // the hold therefore denies. Never blocks: releases and denies are
        // ordinary handler calls in this loop's turn, not spawned tasks
        // awaiting anything (the loop must stay live; see serve_exec).
        // Warm-link control requests whose store read is applied: served
        // now, each against that read and nothing else.
        loop_budget.enter("ctl-ready");
        // Warm exec requests held for a link still in flight: served again
        // through the same read as a new request once their link is ready,
        // gone, or the hold ran out.
        for req in conn.take_ready_held(filament_transport::clock::Instant::now()) {
            ctl_reads.push(req);
        }
        // Requests that arrived while a read was in flight get their own.
        start_ctl_read(&mut *ctl_reads, &mut *read_seqs, &read_lane, &host, &read_losses.ctl);
        while let Some((req, view)) = ctl_reads.next_ready() {
            let _view = conn.scope_store_view(Some(view));
            if let ReqKind::FleetRendezvous { name } = req.kind.clone() {
                broker_fleet_rendezvous(&conn, &fleet_verified, log.as_ref(), name, req).await;
            } else if matches!(&req.kind, ReqKind::Bootstrap { .. }) {
                // A bootstrap held for its link: served by the handler a new
                // one meets (it defers its reply to the peer's ack).
                ports.daemon.warm_bootstrap(&conn, &tx, req).await;
            } else {
                ports.daemon.warm_req(&conn, &mut *l2_muxes, &tx, req).await;
            }
        }
        // Held events left waiting (a lost read's, say) get a read.
        start_held_read(&mut *held, &mut *read_seqs, &read_lane, &host, &ports.store, &revocation_reads, &devices, &read_losses.held);
        // A read-lane job that has not come back stalls all of the above: say
        // so (once, and again when it is over). Only said, never acted on.
        if let Some(line) = lane_watch.observe(read_lane.running_for(), held.len()) {
            log.critical(&line);
        }
        // So does a priority-lane job: links' identity proofs and the
        // owner's cuts wait behind it.
        if let Some(line) = priority_watch.observe(
            "priority",
            "identity proofs, access changes and rosters",
            priority_lane.running_for(),
        ) {
            log.critical(&line);
        }
        // And a store-lane job: every write queued behind it waits (access
        // gossip, LAN learning, fleet indexing, auth-key admissions).
        if let Some(line) = store_watch.observe(
            "store",
            "access gossip, LAN, fleet-index and auth-key writes",
            store_lane.running_for(),
        ) {
            log.critical(&line);
        }
    }
}
