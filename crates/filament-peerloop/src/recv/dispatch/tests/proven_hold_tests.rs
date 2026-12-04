//! A link's ChannelReady held for its proven identity challenge is always
//! released, and never held when nothing would release it.

use super::{proven_hold_registered, settle_proven_hold, ProvenHolds};
use filament_transport::clock::Instant;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

struct HeldTransport;

#[async_trait::async_trait]
impl filament_transport::net::Transport for HeldTransport {
    async fn send_control(&self, _msg: &Value) -> anyhow::Result<()> {
        Ok(())
    }
    async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> anyhow::Result<()> {
        Ok(())
    }
    async fn flush(&self) -> anyhow::Result<()> {
        Ok(())
    }
    fn max_payload(&self) -> usize {
        64 * 1024
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

fn holds() -> ProvenHolds {
    Arc::new(Mutex::new(HashMap::new()))
}

/// An identity port that registered no hold (it has no way to challenge):
/// the DirectReady must not hold the link's ChannelReady, since only a
/// registered hold is ever released.
#[test]
fn no_registered_hold_means_the_channel_ready_goes_out_now() {
    let h = holds();
    assert!(!proven_hold_registered(&h, "pid-a"));
    let t: Arc<dyn filament_transport::net::Transport> = Arc::new(HeldTransport);
    h.lock().unwrap().insert("pid-a".into(), (t, Instant::now()));
    assert!(proven_hold_registered(&h, "pid-a"));
    assert!(!proven_hold_registered(&h, "pid-b"), "a hold is per link");
}

/// Settling a challenge hands back the held ChannelReady exactly once, so the
/// caller emits it; the deadline's release then finds nothing to emit twice.
#[test]
fn settling_a_challenge_hands_back_the_held_channel_ready_once() {
    let h = holds();
    let t: Arc<dyn filament_transport::net::Transport> = Arc::new(HeldTransport);
    h.lock().unwrap().insert("pid-a".into(), (t.clone(), Instant::now()));
    let released = settle_proven_hold(&h, "pid-a").expect("the held ChannelReady was dropped, not released");
    assert!(Arc::ptr_eq(&released, &t), "released the wrong transport");
    assert!(settle_proven_hold(&h, "pid-a").is_none(), "released twice");
    assert!(!proven_hold_registered(&h, "pid-a"));
}

/// The two handlers that end a proven hold go through these rules: the
/// DirectReady emits when no hold was registered, and an identity-unavailable
/// answer emits what it releases. Before, the first held unconditionally and
/// the second dropped the held ChannelReady, so the link never became ready.
#[test]
fn the_handlers_release_what_they_settle() {
    let links = include_str!("../handlers/links.rs");
    assert!(
        links.contains("if !proven_hold_registered(&st.pending_proven, &pid) {"),
        "links.rs: a DirectReady holds ChannelReady without checking a hold exists"
    );
    let identity = include_str!("../handlers/control_identity.rs");
    let settle = identity
        .find("settle_proven_hold(&st.pending_proven, &pid)")
        .expect("control_identity.rs: identity-unavailable no longer settles through settle_proven_hold");
    let after = &identity[settle..];
    let emit = after.find("Ev::sourced_channel_ready(").expect("the settled hold is not emitted");
    assert!(emit < 200, "control_identity.rs: the settled hold is not emitted where it is released");
    assert!(
        !identity.contains("pending_proven.lock().unwrap().remove(&pid);"),
        "control_identity.rs drops a proven hold without releasing it"
    );
}
