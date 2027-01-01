//! A link's ChannelReady held for its proven identity challenge is always
//! released, and never held when nothing would release it.

use super::{proven_hold_registered, release_withheld_at_deadline, settle_proven_hold, ProvenHolds, WithheldReady};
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

/// Settling a challenge whose ChannelReady a DirectReady WITHHELD hands it
/// back exactly once, so the caller emits it; the deadline then finds nothing
/// to emit twice.
#[test]
fn settling_a_withheld_challenge_hands_back_the_channel_ready_once() {
    let h = holds();
    let w: WithheldReady = Default::default();
    let t: Arc<dyn filament_transport::net::Transport> = Arc::new(HeldTransport);
    h.lock().unwrap().insert("pid-a".into(), (t.clone(), Instant::now()));
    w.lock().unwrap().insert("pid-a".into());
    let released = settle_proven_hold(&h, &w, "pid-a").expect("the withheld ChannelReady was dropped, not released");
    assert!(Arc::ptr_eq(&released, &t), "released the wrong transport");
    assert!(settle_proven_hold(&h, &w, "pid-a").is_none(), "released twice");
    assert!(!release_withheld_at_deadline(&h, &w, "pid-a"), "the deadline released it again");
    assert!(!proven_hold_registered(&h, "pid-a"));
}

/// A challenge issued at ChannelReady (a code receive's peer, which has no
/// identity) holds nothing back: its link is already ready. Its answer drops
/// the hold and re-emits NOTHING. Re-emitting ran ChannelReady again, which
/// challenged again, which the peer answered again: the receive never
/// finished (pty_flows receive_by_code_in_a_terminal_exits_right_after_done).
#[test]
fn settling_a_challenge_that_withheld_nothing_emits_nothing() {
    let h = holds();
    let w: WithheldReady = Default::default();
    let t: Arc<dyn filament_transport::net::Transport> = Arc::new(HeldTransport);
    h.lock().unwrap().insert("pid-c".into(), (t, Instant::now()));
    assert!(settle_proven_hold(&h, &w, "pid-c").is_none(), "a ChannelReady that was never withheld was re-emitted");
    assert!(!proven_hold_registered(&h, "pid-c"), "the hold was not dropped");
}

/// The deadline releases a withheld ChannelReady once and drops its hold.
#[test]
fn the_deadline_releases_a_withheld_channel_ready_once() {
    let h = holds();
    let w: WithheldReady = Default::default();
    let t: Arc<dyn filament_transport::net::Transport> = Arc::new(HeldTransport);
    h.lock().unwrap().insert("pid-d".into(), (t, Instant::now()));
    w.lock().unwrap().insert("pid-d".into());
    assert!(release_withheld_at_deadline(&h, &w, "pid-d"));
    assert!(!proven_hold_registered(&h, "pid-d"));
    assert!(!release_withheld_at_deadline(&h, &w, "pid-d"), "released twice");
}

/// A device proven but cut: its withheld ChannelReady is never released, not
/// even at the deadline (it was, 3 s later, for the retired link), and the
/// store-done cut branch ends the hold this way.
#[test]
fn a_cut_device_s_withheld_channel_ready_is_never_released() {
    let h = holds();
    let w: WithheldReady = Default::default();
    let t: Arc<dyn filament_transport::net::Transport> = Arc::new(HeldTransport);
    h.lock().unwrap().insert("pid-c".into(), (t, Instant::now()));
    w.lock().unwrap().insert("pid-c".into());
    super::drop_cut_hold(&h, &w, "pid-c");
    assert!(!proven_hold_registered(&h, "pid-c"));
    assert!(!release_withheld_at_deadline(&h, &w, "pid-c"), "released at the deadline for a cut device");
    let store_done = tunlion_source_scan::source!("../phases/store_done.rs");
    let cut = store_done.find("} else if standing == crate::access_store::PeerStanding::Cut {").expect("the cut branch");
    let ends = &store_done[cut..cut + 400];
    assert!(
        ends.contains("drop_cut_hold(&st.pending_proven, &st.ready_withheld, &pid)"),
        "store_done.rs: the cut branch leaves the withheld ChannelReady for the deadline"
    );
}

/// The two handlers that end a proven hold go through these rules: the
/// DirectReady emits when no hold was registered, and an identity-unavailable
/// answer emits what it releases. Before, the first held unconditionally and
/// the second dropped the held ChannelReady, so the link never became ready.
#[test]
fn the_handlers_release_what_they_settle() {
    let links = tunlion_source_scan::source!("../handlers/links.rs");
    assert!(
        links.contains("if !proven_hold_registered(&st.pending_proven, &pid) {"),
        "links.rs: a DirectReady holds ChannelReady without checking a hold exists"
    );
    let identity = tunlion_source_scan::source!("../handlers/control_identity.rs");
    let settle = identity
        .find("settle_proven_hold(&st.pending_proven, &st.ready_withheld, &pid)")
        .expect("control_identity.rs: identity-unavailable no longer settles through settle_proven_hold");
    let after = &identity[settle..];
    let emit = after.find("Ev::sourced_channel_ready(").expect("the settled hold is not emitted");
    assert!(emit < 200, "control_identity.rs: the settled hold is not emitted where it is released");
    assert!(
        !identity.contains("pending_proven.lock().unwrap().remove(&pid);"),
        "control_identity.rs drops a proven hold without releasing it"
    );
    // Only the DirectReady withholds, and its deadline releases only that.
    assert!(links.contains("st.ready_withheld.lock().unwrap_or_else(|e| e.into_inner()).insert(pid.clone());"));
    assert!(links.contains("if release_withheld_at_deadline(&hold_pending, &hold_withheld, &hold_pid) {"));
}
