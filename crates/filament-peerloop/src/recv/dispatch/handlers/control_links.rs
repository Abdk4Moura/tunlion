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
}
