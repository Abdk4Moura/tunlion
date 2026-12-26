//! The path prober, first piece (docs/design/durable-peer-session.md): a
//! device whose link carries nothing yet keeps a direct probe in flight beside
//! the build, and a probe that wins is adopted as the link's transport.
//!
//! A WebRTC build started while the path was down fails its connectivity
//! checks there and holds the device's link until its connect watchdog, and
//! nothing it does notices the path coming back. Each end probes direct on its
//! own decision (`path_probe_binding`), so the two probes meet without either
//! asking; a probe re-arms when the last one ends, which is the cadence.

use super::{Conn, DirectIntent};

impl Conn {
    /// The binding a direct probe for `pid` dials with, when the link wants
    /// one: a device link that is not direct and has no transport (a build
    /// that has not connected), with no direct attempt already in flight.
    /// Pure over the link table.
    /// A link whose last probe the dial path refused (it armed nothing:
    /// direct off, the peer cut or WebRTC-only, the drain full) wants none
    /// again for that generation: asked on every pass, it fired four times a
    /// second for as long as the build ran (#892 gate F4-F6 logs).
    pub(super) fn path_probe_binding(&self, pid: &str) -> Option<(String, String)> {
        let link = self.links.get(pid)?;
        if link.direct || link.transport.is_some() || self.direct_pending.contains_key(pid) {
            return None;
        }
        if self.resil.path_probe_refused.get(pid) == Some(&link.generation) {
            return None;
        }
        link.expected_secret.clone()
    }

    /// Arm a direct probe beside every link that wants one, and record the
    /// ones the dial path refused (`path_probe_binding`).
    pub(crate) async fn tick_path_prober(&mut self) {
        self.resil
            .path_probe_refused
            .retain(|pid, generation| self.links.get(pid).is_some_and(|l| l.generation == *generation));
        let wanted: Vec<(String, (String, String))> = self
            .links
            .keys()
            .filter_map(|pid| self.path_probe_binding(pid).map(|b| (pid.clone(), b)))
            .collect();
        for (pid, (name, secret)) in wanted {
            self.start_direct_inner(&pid, &name, &secret, DirectIntent::Probe).await;
            if !self.direct_pending.contains_key(&pid) {
                if let Some(generation) = self.links.get(&pid).map(|l| l.generation) {
                    self.resil.path_probe_refused.insert(pid, generation);
                }
            }
        }
    }

    /// Does a probe's winner wait as a standby (the upgrade prober's
    /// verify-before-switch), or is it the link's transport now? A standby
    /// only when the link has a transport serving it; a link that carries
    /// nothing takes the winner at once.
    pub(super) fn probe_winner_is_standby(&self, pid: &str) -> bool {
        self.links.get(pid).is_some_and(|l| l.transport.is_some())
    }
}
