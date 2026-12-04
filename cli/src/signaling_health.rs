//! CLI shim over `filament_peerloop::recv::signaling_health`.
//!
//! The signaling link's health record moved with the receive dispatch loop, so
//! the loop and the CLI's `status`/`doctor` read the SAME process state. Keeping
//! a second copy here made the daemon's `cap-status` report `unknown` while the
//! loop was reconnecting.
#![allow(unused_imports)]

pub(crate) use filament_peerloop::recv::signaling_health::*;

/// Observation cache for `status`/`doctor`; the loop's `Health` is the owner.
/// It holds the record, not a rendering of it, so ages are read when asked.
static REPORTED: std::sync::Mutex<Option<Health>> = std::sync::Mutex::new(None);

pub(crate) fn report(health: &Health) {
    *REPORTED.lock().unwrap_or_else(|e| e.into_inner()) = Some(health.clone());
}

pub(crate) fn snapshot_json() -> serde_json::Value {
    snapshot_json_at(filament_transport::clock::now())
}

fn snapshot_json_at(now: filament_transport::clock::Instant) -> serde_json::Value {
    REPORTED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|h| h.snapshot_at(now))
        .unwrap_or_else(|| serde_json::json!({ "state": "unknown", "connected": false }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// #945: a daemon off the server for minutes said "for 0s". The loop
    /// reports only when the state changes, and the cache kept the rendering
    /// from that moment, so the age it carried never grew. The age is read
    /// when `status` asks, from the time the outage began.
    #[test]
    fn the_outage_age_grows_between_reports() {
        let mut h = Health::default();
        h.note_serving();
        h.note_down("silent for 30s");
        let down_at = filament_transport::clock::now();
        report(&h);
        let later = snapshot_json_at(down_at + Duration::from_secs(185));
        assert_eq!(later["state"], "reconnecting", "{later}");
        let secs = later["for_secs"].as_u64().unwrap();
        assert!((185..=186).contains(&secs), "for {secs}s, 185 s after the drop: {later}");
    }
}
