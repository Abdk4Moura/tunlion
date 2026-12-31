//! Inbound opens naming a sid in THIS end's half are accepted, counted, and
//! can never fence this end's own allocations.
//!
//! The two ends are meant to allocate from disjoint halves (the answerer sets
//! `0x4000_0000`), but the WebRTC fallback and the legacy role election can
//! leave both ends with the same role, so refusing such an open would break
//! shells and forwards on those links. Each test drives one ingress over a
//! link where this end is NOT the answerer, with a sid in our half
//! (`0x8000_00xx`): it must get past the sid check exactly as the peer's
//! half does, bump `our_half_sid_opens`, and leave our next allocation open.

use crate::l2::{Mux, MuxMap, L2_SID_BASE};
use crate::shell_gate::link_fixture::{conn_with, link, StoreHost, PID};
use anyhow::Result;
use async_trait::async_trait;
use filament_transport::net::Transport;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const PEER_BIT: u32 = 0x4000_0000;

/// A live link on which this end is not the answerer; records controls.
pub(crate) struct Recording {
    controls: Mutex<Vec<Value>>,
}

impl Recording {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Recording { controls: Mutex::new(Vec::new()) })
    }
    pub(crate) fn sent(&self) -> Vec<Value> {
        self.controls.lock().unwrap().clone()
    }
}

#[async_trait]
impl Transport for Recording {
    async fn send_control(&self, msg: &Value) -> Result<()> {
        self.controls.lock().unwrap().push(msg.clone());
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
    fn is_alive(&self) -> bool {
        true
    }
    fn sid_answerer(&self) -> bool {
        false
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

fn ours(n: u32) -> u32 {
    L2_SID_BASE | n
}

fn theirs(n: u32) -> u32 {
    L2_SID_BASE | PEER_BIT | n
}

/// A scratch config dir, removed on drop.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new() -> Scratch {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "tunlion-peer-sid-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A Conn with one link over `t` whose identity resolved to no grant.
async fn conn(t: Arc<Recording>) -> (crate::conn::Conn, tokio::net::TcpStream, Scratch) {
    let dir = Scratch::new();
    let host: Arc<dyn crate::host::HostServices> =
        Arc::new(StoreHost { dir: dir.path().to_path_buf(), me: [7u8; 32] });
    let mut l = link(host.clone(), None, None);
    l.transport = Some(t);
    let (conn, far) = conn_with(host, l).await;
    (conn, far, dir)
}

/// The counter only grows; tests run in parallel, so compare before/after.
fn counted() -> u64 {
    crate::l2::our_half_sid_opens()
}

#[test]
fn is_peer_sid_names_only_the_other_half() {
    let t = Recording::new();
    assert!(!crate::l2::is_peer_sid(t.as_ref(), ours(1)));
    assert!(crate::l2::is_peer_sid(t.as_ref(), theirs(1)));
    assert!(!crate::l2::is_peer_sid(t.as_ref(), 5), "a low (file) sid is never an L2 open");
    let before = counted();
    crate::l2::note_inbound_sid(t.as_ref(), theirs(1), "test");
    crate::l2::note_inbound_sid(t.as_ref(), 5, "test");
    crate::l2::note_inbound_sid(t.as_ref(), ours(1), "test");
    assert!(counted() > before, "only the our-half sid is counted");
}

#[cfg(feature = "forward-server")]
#[tokio::test]
async fn l2_open_in_our_half_is_accepted_and_does_not_fence_us() {
    let t = Recording::new();
    let mux = Mux::new(t.clone(), Arc::new(crate::host::NoHost));
    let open = |sid: u32| json!({ "type": "l2-open", "sid": sid, "host": "127.0.0.1", "rport": 9 });
    let before = counted();
    assert!(matches!(
        mux.accept_control(&open(ours(5)), false).await,
        crate::l2::OpenVerdict::Accept { .. }
    ));
    assert!(counted() > before);
    assert!(mux.has_stream(ours(5)).await);
    let next = mux.alloc_sid();
    assert!(!mux.pty_sid_retired(next));
    assert!(mux.register(next).await.is_some(), "our next allocation still opens");
}

#[tokio::test]
async fn pty_open_in_our_half_is_accepted_as_before() {
    use crate::shell::admit::{admit_pty_open, ShellAdmission, ShellAdmissionConfig};
    let t = Recording::new();
    let (mut c, _far, _dir) = conn(t.clone()).await;
    let cfg = ShellAdmissionConfig { serving: true };
    let open = |sid: u32| json!({ "type": "pty-open", "sid": sid, "cols": 80, "rows": 24 });
    let before = counted();
    // No grant on this link: both halves reach the gate and are denied there.
    let v = admit_pty_open(&mut c, PID, &open(ours(9)), &cfg, &None, |_| false).await;
    assert!(matches!(v, ShellAdmission::Denied(_)), "our half reaches the gate");
    assert!(counted() > before);
    let v = admit_pty_open(&mut c, PID, &open(theirs(9)), &cfg, &None, |_| false).await;
    assert!(matches!(v, ShellAdmission::Denied(_)));
}

#[tokio::test]
async fn exec_open_in_our_half_is_accepted_as_before() {
    use crate::shell::admit::{admit_exec_open, ShellAdmission, ShellAdmissionConfig};
    let t = Recording::new();
    let (mut c, _far, _dir) = conn(t.clone()).await;
    let cfg = ShellAdmissionConfig { serving: true };
    let open = |sid: u32, err_sid: u32| {
        json!({ "type": "exec-open", "sid": sid, "err_sid": err_sid, "argv": ["/bin/true"] })
    };
    let before = counted();
    for (sid, err_sid) in [(ours(3), theirs(4)), (theirs(3), ours(4)), (theirs(3), theirs(4))] {
        let v = admit_exec_open(&mut c, PID, &open(sid, err_sid), &cfg, &None, &|_| None).await;
        assert!(matches!(v, ShellAdmission::Denied(_)), "sid {sid:#x} err_sid {err_sid:#x}");
    }
    assert!(counted() >= before + 2, "both our-half sids are counted");
}

#[cfg(feature = "mount-server")]
#[tokio::test]
async fn mount_open_in_our_half_is_accepted_as_before() {
    let t = Recording::new();
    let (mut c, _far, dir) = conn(t.clone()).await;
    let mut muxes = MuxMap::new();
    let open = |sid: u32| json!({ "type": "mount-open", "sid": sid, "root": "." });
    let before = counted();
    let crate::mount::MountOpen::Denied(d) =
        crate::mount::handle_mount_open(&mut c, PID, &open(ours(11)), &mut muxes, dir.path()).await
    else {
        panic!("our half reaches the gate, which refuses it");
    };
    assert!(counted() > before);
    d.refuse(&c).await;
    assert!(
        t.sent().iter().any(|m| m["type"] == "l2-close" && m["sid"] == ours(11)),
        "the refusal names the open's sid"
    );
}

#[tokio::test]
async fn sync_open_in_our_half_is_accepted_as_before() {
    use crate::sync::{admit_sync_open, SyncAdmission};
    let t = Recording::new();
    let (mut c, _far, dir) = conn(t.clone()).await;
    let mut muxes = MuxMap::new();
    let open = |sid: u32| json!({ "type": "sync-open", "sid": sid, "root": "", "dry_run": true });
    let before = counted();
    let v = admit_sync_open(&mut c, PID, &open(ours(13)), &mut muxes, dir.path()).await;
    assert!(!matches!(v, SyncAdmission::Ignored), "our half reaches the next rule");
    assert!(counted() > before);
}

#[tokio::test]
async fn forward_open_in_our_half_is_parked_as_before() {
    use crate::l2::forward::{admit_forward_open, ForwardAdmission, ForwardConfig};
    let t = Recording::new();
    let (mut c, _far, _dir) = conn(t.clone()).await;
    let mut muxes = MuxMap::new();
    let allow = |_: Option<&[u8; 32]>, _: &str, _: u16| true;
    let cfg = ForwardConfig { l2_enabled: true, target_allowed: &allow };
    let open = |sid: u32| json!({ "type": "l2-open", "sid": sid, "host": "127.0.0.1", "rport": 9 });
    // No grant: denied by the gate, and eligible for a re-drive either way.
    for sid in [ours(15), theirs(15)] {
        match admit_forward_open(&mut c, PID, &open(sid), &mut muxes, &cfg).await {
            ForwardAdmission::Denied(d) => assert!(d.park.is_some(), "sid {sid:#x}"),
            _ => panic!("expected a denial"),
        }
    }
}
