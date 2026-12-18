//! Which link carries a device's overlay host route: ONE decision.
//!
//! A device can hold several links at once (after a daemon restart: the
//! local-network link and the direct one). The route to it used to ride the
//! link whose announce was accepted last, a side effect of message order: the
//! other link's announce could be refused as a stale sequence, and when the
//! link the route rode died nothing moved it, so the overlay to the device
//! stayed dead while a live link to it carried exec (mesh-matrix fleet_mixed,
//! step 10 restart a).
//!
//! Now an announce that verifies on a link's own channel binding only RECORDS
//! that binding (the loop's `l3_verified`, and the link's datagram pump through
//! `MeshTunnel::attach_peer`). The route is [`crate::link_manager::route_link`]'s
//! answer over the links and their bindings, derived again whenever a link's
//! verdict changes, a link leaves ([`crate::conn::Conn::link_epoch`]) or a
//! binding is recorded or dropped ([`RouteState::binding_changed`]). A link
//! taking over is just the answer changing. [`derive`] is the only caller of
//! `MeshTunnel::route_host` (guarded below).

use std::collections::HashMap;
use std::net::IpAddr;

use crate::conn::Conn;
use crate::host::LogSink;
use crate::mesh::MeshTunnel;

/// What the routes were last derived from, and where each one rides.
#[derive(Debug, Default)]
pub struct RouteState {
    seen_epoch: Option<u64>,
    dirty: bool,
    /// Device key -> the link (pid, transport generation) its host route rides.
    routed: HashMap<[u8; 32], (String, u64)>,
}

impl RouteState {
    /// A link's binding was recorded or dropped: derive again.
    pub fn binding_changed(&mut self) {
        self.dirty = true;
    }

    /// The link device `key`'s host route rides, as last installed.
    pub fn routed(&self, key: &[u8; 32]) -> Option<&str> {
        self.routed.get(key).map(|(pid, _)| pid.as_str())
    }
}

/// One route to install: device `key`'s host route goes to link `pid`.
pub struct RouteMove {
    pub key: [u8; 32],
    pub pid: String,
    transport_id: u64,
    pub t: std::sync::Arc<dyn filament_transport::net::Transport>,
    /// The link it rode before, if another.
    pub from: Option<String>,
    pub who: String,
}

/// The routes that must move: for every bound device, `route_link`'s answer
/// where it differs from the link (and transport generation) the route rides.
/// Empty unless a verdict, a link or a binding changed since the last plan.
/// A device with no live bound link keeps its route where it was (its
/// datagrams drop until a link comes back; retracting would reset a session
/// across a repair).
pub fn plan(conn: &Conn, bound: &HashMap<String, [u8; 32]>, st: &mut RouteState) -> Vec<RouteMove> {
    let epoch = conn.link_epoch();
    if !st.dirty && st.seen_epoch == Some(epoch) {
        return Vec::new();
    }
    st.dirty = false;
    st.seen_epoch = Some(epoch);
    let mut keys: Vec<[u8; 32]> = bound.values().copied().collect();
    keys.sort_unstable();
    keys.dedup();
    st.routed.retain(|k, _| keys.contains(k));
    let mut moves = Vec::new();
    for key in keys {
        let Some(pid) = crate::conn::l3_route_link(conn, &key, &|p| bound.get(p).copied()) else {
            continue;
        };
        let Some((transport_id, Some(t), name)) = conn
            .links
            .get(&pid)
            .map(|l| (l.transport_id, l.transport.clone(), l.verified_name.clone()))
        else {
            continue;
        };
        let before = st.routed.get(&key);
        if before == Some(&(pid.clone(), transport_id)) {
            continue;
        }
        let from = before.map(|(p, _)| p.clone()).filter(|p| *p != pid);
        let who = crate::mesh::l3_peer_name(name.as_deref(), &key);
        moves.push(RouteMove { key, pid, transport_id, t, from, who });
    }
    moves
}

impl RouteState {
    /// `mv` is installed: the route rides its link now.
    pub fn installed(&mut self, mv: &RouteMove) {
        self.routed.insert(mv.key, (mv.pid.clone(), mv.transport_id));
    }
}

/// Install [`plan`]'s moves: the one place a host route is installed or moved.
pub async fn derive(
    conn: &Conn,
    mesh: &dyn MeshTunnel,
    bound: &HashMap<String, [u8; 32]>,
    st: &mut RouteState,
    log: &dyn LogSink,
) {
    for mv in plan(conn, bound, st) {
        let v6 = IpAddr::V6(filament_overlay::addr_from_pubkey(&mv.key));
        let v4 = filament_overlay::addr_v4_from_pubkey(&mv.key);
        mesh.route_host(&mv.pid, v6, Some(v4), mv.t.clone()).await;
        match &mv.from {
            Some(from) => log.say_folded(&format!("  L3 route to {} moved from link {from} to {}", mv.who, mv.pid)),
            None => log.debug(&format!("  L3 route to {} rides link {}", mv.who, mv.pid)),
        }
        st.installed(&mv);
    }
}

#[cfg(test)]
mod tests {
    /// Nothing but [`super::derive`] installs or moves a host route: every
    /// production call of `route_host` in the crate is in this file, and the
    /// route table's `insert_host` is reached only from `L3::route_host`.
    #[test]
    fn only_derive_installs_or_moves_a_host_route() {
        let files = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]);
        let mut callers = Vec::new();
        let mut inserts = Vec::new();
        for (rel, text) in &files {
            let prod = tunlion_source_scan::production(text);
            for (n, line) in prod.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                if code.contains(concat!(".route_", "host(")) {
                    callers.push(format!("{rel}:{}", n + 1));
                }
                if code.contains(concat!("insert_", "host(")) && !code.contains("fn insert_host") {
                    inserts.push(format!("{rel}:{}", n + 1));
                }
                assert!(
                    !code.contains(concat!(".add_", "peer(")),
                    "{rel}:{}: add_peer installs a route as a side effect; attach the link and let derive route it",
                    n + 1
                );
            }
        }
        assert!(
            callers.iter().all(|c| c.starts_with("crates/filament-peerloop/src/recv/l3_route.rs")
                || c.starts_with("crates/filament-peerloop/src/l3/mod.rs")),
            "route_host called outside derive: {callers:?}"
        );
        assert!(
            callers.iter().any(|c| c.starts_with("crates/filament-peerloop/src/recv/l3_route.rs")),
            "derive no longer routes: {callers:?}"
        );
        assert_eq!(inserts.len(), 1, "insert_host reached from more than L3::route_host: {inserts:?}");
        let l3 = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(
            "crates/filament-peerloop/src/l3/mod.rs",
        ));
        let body = tunlion_source_scan::body_of(&l3, "pub async fn route_host(", "    }");
        assert!(body.contains(concat!("insert_", "host(")), "the one insert_host is not in L3::route_host");
        let l3_callers: Vec<_> = callers.iter().filter(|c| c.contains("l3/mod.rs")).collect();
        assert!(l3_callers.len() <= 1, "L3 calls route_host from more than its trait impl: {l3_callers:?}");
    }
}
