//! A slow provisional promotion (an fsync stall) must not hold the
//! announce caller: the check runs on the priority store lane and the
//! route installs on its completion.

use super::*;
use filament_id::DeviceCert;
use crate::recv::ports::{RecvIdentity, RecvStore};
use std::sync::atomic::{AtomicUsize, Ordering};

fn fail() -> ! {
    panic!("this test capability was not expected to be called")
}

struct DummyTransport;

#[async_trait::async_trait]
impl Transport for DummyTransport {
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
        1024
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

fn dummy_transport() -> Arc<dyn Transport> {
    Arc::new(DummyTransport)
}

fn dummy_announce() -> filament_overlay::Announce {
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(
        &ring::rand::SystemRandom::new(),
    )
    .unwrap();
    let id = filament_overlay::Identity::from_pkcs8(pkcs8.as_ref()).unwrap();
    id.announce(1, b"cb")
}

/// A provisional identity that is always there to promote.
struct SlowIdentity {
    cert: Option<DeviceCert>,
    cleared: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl RecvIdentity for SlowIdentity {
    async fn issue_proven_challenge_and_hold(
        &self,
        _: &Conn,
        _: &str,
        _: &Arc<dyn Transport>,
        _: &Arc<std::sync::Mutex<HashMap<String, (Arc<dyn Transport>, Instant)>>>,
        _: &mut HashMap<String, ([u8; 32], Instant, [u8; 32])>,
    ) {
        fail()
    }
    async fn respond_to_identity_challenge(&self, _: &Arc<dyn Transport>, _: &Value, _: Option<(String, String)>) {
        fail()
    }
    fn verify_identity_expose(
        &self,
        _: &Conn,
        _: &str,
        _: &Value,
        _: &HashMap<String, ([u8; 32], Instant, [u8; 32])>,
        _: Option<(&str, &str)>,
    ) -> Option<DeviceCert> {
        fail()
    }
    fn record_exposed_identity(&self, _: &str, _: &DeviceCert) -> ExposeRecord {
        fail()
    }
    fn store_provisional_identity(&self, _: &str, _: &DeviceCert) -> anyhow::Result<()> {
        fail()
    }
    fn load_provisional_identity(&self, _: &str) -> Option<DeviceCert> {
        self.cert.clone()
    }
    fn clear_provisional_identity(&self, _: &str) { self.cleared.fetch_add(1, Ordering::SeqCst); }
    fn local_device_cert(&self) -> Option<DeviceCert> {
        None
    }
    async fn maybe_request_cert_renewal(&self, _: &Conn, _: &str) {}
    fn renew_device_cert(&self, _: &[u8; 32]) -> CertRenewal {
        CertRenewal::Refused
    }
    fn adopt_renewed_cert(&self, _: &Value) {}
    async fn respond_to_auth_key_enroll_request(&self, _: &mut Conn, _: String, _: Value) {}
    async fn handle_auth_key_enroll_response(&self, _: &mut Conn, _: String, _: Value) {}
    fn gate_settle_ms(&self) -> u64 {
        0
    }
    fn hold_expired(&self, _: Instant) -> bool {
        true
    }
    async fn resend_identity_challenge(
        &self,
        _: &Arc<dyn Transport>,
        _: &str,
        _: &HashMap<String, ([u8; 32], Instant, [u8; 32])>,
    ) -> bool {
        false
    }
    fn device_name_for_pub(&self, _: &[u8; 32]) -> Option<String> {
        None
    }
    fn device_cert_revoked(&self, _: &[u8; 32]) -> bool {
        false
    }
    fn device_tombstoned(&self, _: &[u8; 32]) -> bool {
        false
    }
    fn sibling_admissible(&self, _: &[u8; 32]) -> bool {
        false
    }
    fn owner_pub_for_resources(&self) -> Option<[u8; 32]> {
        None
    }
    fn reinvite_for(&self, _: &[u8; 32]) -> Option<crate::refusal::Reinvite> {
        None
    }
    fn reinvite_refusal(
        &self,
        refusal: crate::refusal::Refusal,
        _: Option<&[u8; 32]>,
    ) -> crate::refusal::Refusal {
        refusal
    }
    fn enroll_channel(&self, _: &[u8; 32]) -> String {
        String::new()
    }
    fn is_armed(&self) -> bool {
        false
    }
    fn verify_and_store_roster(&self, _: &Value, _: &[u8; 32], _: u64) -> anyhow::Result<bool> {
        Ok(false)
    }
    fn verify_depart(
        &self,
        _: &[u8; 32],
        _: &str,
        _: &[u8; 64],
    ) -> std::result::Result<(), &'static str> {
        Err("this capability was not expected to be called")
    }
    fn fleet_channel(&self) -> Option<String> {
        None
    }
    fn fleet_rv(&self) -> Option<String> {
        None
    }
    fn is_fleet_channel(&self, _: &str) -> bool {
        false
    }
    fn make_fleet_hello(&self, _: &[u8], _: &str) -> anyhow::Result<Value> {
        fail()
    }
    fn fleet_owner_pub(&self) -> Option<[u8; 32]> {
        None
    }
}

/// A one-shot release gate for the slow-store fake: the promotion blocks
/// until the test releases it, bounded so a test that never reaches the
/// promotion (or fails an assertion before releasing) cannot strand the
/// lane worker forever, the wait times out and the promotion errors.
struct TestGate {
    released: Mutex<bool>,
    cond: std::sync::Condvar,
}

impl TestGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            released: Mutex::new(false),
            cond: std::sync::Condvar::new(),
        })
    }

    fn wait(&self) -> anyhow::Result<()> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut released = self.released.lock().unwrap();
        while !*released {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                anyhow::bail!("test gate: promotion never released within bound");
            }
            let (guard, _) = self.cond.wait_timeout(released, remaining).unwrap();
            released = guard;
        }
        Ok(())
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.cond.notify_all();
    }
}

/// A store whose promotion write blocks until the test releases it,
/// like an fsync stall under load.
struct SlowStore {
    promoted: Arc<AtomicUsize>,
    gate: Arc<TestGate>,
}

#[async_trait::async_trait]
impl RecvStore for SlowStore {
    fn devices_path(&self) -> PathBuf {
        PathBuf::new()
    }
    fn devices_touch(
        &self,
        _: &str,
        _: Option<std::net::Ipv6Addr>,
        _: Option<std::net::Ipv4Addr>,
    ) {
    }
    fn devices_remove(&self, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn devices_store(&self, _: &str, _: &str) -> anyhow::Result<String> {
        fail()
    }
    fn devices_store_new(&self, _: &str, _: &str, _: Option<&str>) -> anyhow::Result<String> {
        fail()
    }
    fn device_was_introduced(&self, _: &str) -> bool {
        false
    }
    fn devices_sweep_lapsed(&self, _: u64) -> usize {
        0
    }
    fn devices_upsert_atomic(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<&DeviceCert>,
        _: Option<&[String]>,
        _: Option<u8>,
        _: Option<&str>,
        _: Option<(&[String], u64, u64, u64)>,
        _: bool,
    ) -> anyhow::Result<String> {
        fail()
    }
    fn promote_provisional_identity(
        &self,
        _: &str,
        _: &DeviceCert,
        _: u8,
    ) -> anyhow::Result<()> {
        self.gate.wait()?;
        self.promoted.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn mark_lapsed_now(&self, _: &[u8; 32]) -> Option<String> {
        None
    }
    fn sanitize_device_name(&self, name: &str) -> String {
        name.to_string()
    }
    fn devices_find_by_device_pub(&self, _: &[u8; 32]) -> Option<Value> {
        None
    }
}


/// The announce store check runs on the priority lane: with a store
/// whose promotion write blocks (an fsync stall), queueing the check
/// returns at once, the caller's loop-budget iteration does not trip,
/// and the check still completes with the promotion done once released.
#[tokio::test]
async fn a_slow_store_check_never_holds_the_announce_caller() {
    use crate::host::NoHost;
    use std::sync::Arc;

    let pubkey = [7u8; 32];
    let cert = DeviceCert {
        device_pub: pubkey,
        user_pub: pubkey,
        expires: u64::MAX,
        issued: 0,
        sig: [0; 64],
    };
    let cleared = Arc::new(AtomicUsize::new(0));
    let identity: Arc<dyn RecvIdentity> = Arc::new(SlowIdentity {
        cert: Some(cert),
        cleared: cleared.clone(),
    });
    let promoted = Arc::new(AtomicUsize::new(0));
    let gate = TestGate::new();
    let store: Arc<dyn RecvStore> = Arc::new(SlowStore {
        promoted: promoted.clone(),
        gate: gate.clone(),
    });
    let host: Arc<dyn crate::host::HostServices> = Arc::new(NoHost);
    let cache = crate::access_store::SharedAccessStore::default();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let lane = super::store_lane::StoreLane::start(tx);

    let mut budget = crate::recv::loop_budget::IterationBudget::new(
        std::time::Duration::from_secs(1),
        false,
        None,
    );
    budget.enter("handler");
    let started = std::time::Instant::now();
    let (store2, identity2, host2, cache2) =
        (store.clone(), identity.clone(), host.clone(), cache.clone());
    lane.write("l3-announce check", move || {
        let outcome = super::handlers::control_fleet::announce_store_check(
            super::handlers::control_fleet::AnnounceCheck {
                store: &store2,
                identity: &identity2,
                host: &host2,
                access_cache: &cache2,
                anchor: Some("boxa"),
                who: "boxa",
                pubkey: &pubkey,
                idev: None,
                advertised: &[],
            },
        );
        StoreDone::L3AnnounceChecked(L3AnnounceChecked {
            pid: "p".to_string(),
            transport_id: 1,
            transport: dummy_transport(),
            ann: dummy_announce(),
            ip: std::net::Ipv6Addr::LOCALHOST,
            cb: Vec::new(),
            who: "boxa".to_string(),
            l3_name: "boxa".to_string(),
            outcome,
        })
    });
    let queued_in = started.elapsed();
    let exceeded = budget.finish();
    assert!(exceeded.is_none(), "queueing tripped the loop budget: {exceeded:?}");
    assert!(queued_in < std::time::Duration::from_millis(500), "queueing took {queued_in:?}");
    gate.release();

    let done = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let mut taken = lane.take_done();
            if !taken.is_empty() {
                return taken.remove(0);
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the slow check never completed");
    match done {
        StoreDone::L3AnnounceChecked(checked) => {
            assert!(
                matches!(checked.outcome, L3AnnounceOutcome::Proceed { .. }),
                "the slow promotion did not proceed"
            );
        }
        _other => panic!("unexpected completion kind"),
    }
    assert_eq!(promoted.load(Ordering::SeqCst), 1, "the promotion never ran");
    assert!(cleared.load(Ordering::SeqCst) >= 1, "the provisional was never cleared");
}

