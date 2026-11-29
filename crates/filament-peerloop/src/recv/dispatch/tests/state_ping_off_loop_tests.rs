//! Chaos finding b5980957f8: the C30 state ping awaited each link's control
//! write inline in the `reap` phase, and a write against a link behind a
//! partition parked all three daemons 1.4 to 2.0 s.

use super::*;
use std::sync::atomic::AtomicUsize;

/// A link whose control write never completes, as one behind a partition.
struct Wedged(AtomicUsize);

#[async_trait::async_trait]
impl Transport for Wedged {
    async fn send_control(&self, _msg: &Value) -> Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        std::future::pending::<()>().await;
        Ok(())
    }
    async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> Result<()> {
        Ok(())
    }
    async fn flush(&self) -> Result<()> {
        Ok(())
    }
    fn max_payload(&self) -> usize {
        1024
    }
    fn is_dead(&self) -> bool {
        false
    }
    fn force_close(&self) {}
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[tokio::test]
async fn a_wedged_link_never_holds_the_state_ping_caller() {
    let wedged = Arc::new(Wedged(AtomicUsize::new(0)));
    let t: Arc<dyn Transport> = wedged.clone();
    let mut inflight = HashMap::new();
    let started = Instant::now();
    spawn_state_ping(&mut inflight, "sid-a", t.clone(), json!({ "type": "state" }));
    spawn_state_ping(&mut inflight, "sid-b", t.clone(), json!({ "type": "state" }));
    let waited = started.elapsed();
    assert!(waited < Duration::from_millis(50), "the state ping held its caller {waited:?}");
    tokio::time::timeout(Duration::from_secs(5), async {
        while wedged.0.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the pings were never sent");
    // While a link's ping is still in flight it gets no second one.
    spawn_state_ping(&mut inflight, "sid-a", t.clone(), json!({ "type": "state" }));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(wedged.0.load(Ordering::SeqCst), 2, "a wedged link was pinged twice at once");
    // The bound still ends a wedged ping, and the next tick pings again.
    tokio::time::timeout(STATE_PING_BOUND + Duration::from_secs(3), async {
        while !inflight["sid-a"].is_finished() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a wedged ping outlived its bound");
    spawn_state_ping(&mut inflight, "sid-a", t, json!({ "type": "state" }));
    tokio::time::timeout(Duration::from_secs(5), async {
        while wedged.0.load(Ordering::SeqCst) < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the next tick did not ping again");
}
