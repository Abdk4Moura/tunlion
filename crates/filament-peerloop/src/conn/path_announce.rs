//! A session's path announce through signaling, when no path of the session
//! can carry it (`filament_transport::direct::path_socket`,
//! `announce_through_signaling`; owner, 2026-12-26).
//!
//! The announce is the session's own probe, MACed under a key both ends
//! export from the session, so the server and other members can neither
//! forge nor read what it says; the receiving session takes it as it takes
//! the in-band one (a candidate, validated before bulk goes there). It
//! travels to the peer's current sid, the link's pid.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};

use super::Conn;

/// The signal's type.
pub(crate) const PATH_ANNOUNCE: &str = "path-announce";
/// The longest announce taken from a signal: a probe with eight addresses.
const ANNOUNCE_MAX: usize = 512;

impl Conn {
    /// Each pass: send through signaling what each link's session owes
    /// there (nothing while one of its paths carries its announces).
    pub(crate) fn carry_path_announces(&self) {
        for (pid, link) in &self.links {
            let Some(t) = link.transport.as_ref() else { continue };
            for bytes in filament_transport::direct::path_announces_owed(t.as_ref()) {
                self.log.debug(&format!(
                    "path: the session with {pid} has no path to announce on; announcing through signaling"
                ));
                let sio = self.sio.clone();
                let to = pid.clone();
                let data = json!({ "type": PATH_ANNOUNCE, "v": 1, "b": B64.encode(&bytes) });
                tokio::spawn(async move {
                    let _ = sio.emit("signal", json!({ "to": to, "data": data })).await;
                });
            }
        }
    }

    /// A path announce from `from` through signaling: handed to the
    /// session of the link with that pid, which checks its MAC.
    pub(crate) fn on_path_announce(&self, from: &str, data: &Value) {
        let Some(t) = self.links.get(from).and_then(|l| l.transport.as_ref()) else { return };
        let Some(bytes) = data["b"].as_str().and_then(|b| B64.decode(b).ok()).filter(|b| b.len() <= ANNOUNCE_MAX) else {
            return;
        };
        self.log.debug(&format!("path: an announce from {from} through signaling"));
        filament_transport::direct::path_announce_from_signaling(t.as_ref(), &bytes);
    }
}
