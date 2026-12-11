use filament_transport::clock::now_ms;

use super::{Conn, Link};
use crate::link_manager::liveness::{Liveness, Transition};

impl Conn {
    /// Gather a generation-consistent snapshot. The registry owns the
    /// deadlines and returns any edges to the caller; this observer never
    /// replaces or tears down a primary transport.
    pub(crate) fn observe_heartbeats(&mut self) -> Vec<String> {
        let links = &self.links;
        self.heartbeat
            .retain(|pid, _| links.get(pid).is_some_and(|l| l.transport.is_some()));
        let now = now_ms();
        let mut suspect = Vec::new();
        for (pid, link) in links {
            let Some(t) = link.transport.as_deref() else {
                continue;
            };
            if self
                .heartbeat
                .observe(pid, link.transport_id, t, verified_identity(link), now)
                == Transition::Redial
            {
                suspect.push(pid.clone());
            }
        }
        suspect
    }

    pub(crate) fn link_liveness(&self, pid: &str) -> Liveness {
        let Some(link) = self.links.get(pid) else {
            return Liveness::Down;
        };
        let Some(t) = link.transport.as_deref() else {
            return Liveness::Dialing;
        };
        self.heartbeat.verdict(pid, link.transport_id, t)
    }
}

fn verified_identity(link: &Link) -> bool {
    (link.trusted && link.verified_name.is_some())
        || crate::access_gate::peer_device_key(link).is_some()
}
