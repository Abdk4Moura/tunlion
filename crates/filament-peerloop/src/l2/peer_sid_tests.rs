//! Every inbound open refuses a sid in THIS end's half of the L2 sid space.
//!
//! The two ends allocate from disjoint halves (the answerer sets
//! `0x4000_0000`), so a peer naming a sid in our half is buggy or hostile.
//! Admitting it would let that peer raise our PTY watermark (fencing every sid
//! we could still allocate for the link's life) or collide with our own
//! streams. Each test drives one ingress twice over a link where this end is
//! NOT the answerer: once with a sid in our half (`0x8000_00xx`, must be
//! ignored with nothing registered or sent), once with the same sid in the
//! peer's half (`0xC000_00xx`, must get past the check to the next rule).

use crate::l2::{Mux, MuxMap, L2_SID_BASE};
use crate::shell_gate::link_fixture::{conn_with, link, StoreHost, PID};
use anyhow::Result;
use async_trait::async_trait;
use filament_transport::net::Transport;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const PEER_BIT: u32 = 0x4000_0000;

/// A live link on which this end is not the answerer; records controls.
struct Recording {
    controls: Mutex<Vec<Value>>,
}

impl Recording {
    fn new() -> Arc<Self> {
        Arc::new(Recording { controls: Mutex::new(Vec::new()) })
    }
    fn sent(&self) -> Vec<Value> {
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

#[test]
fn is_peer_sid_names_only_the_other_half() {
    let t = Recording::new();
    assert!(!crate::l2::is_peer_sid(t.as_ref(), ours(1)));
    assert!(crate::l2::is_peer_sid(t.as_ref(), theirs(1)));
    assert!(!crate::l2::is_peer_sid(t.as_ref(), 5), "a low (file) sid is never an L2 open");
}

#[cfg(feature = "forward-server")]
#[tokio::test]
async fn l2_open_in_our_half_is_ignored() {
    let t = Recording::new();
    let mux = Mux::new(t.clone(), Arc::new(crate::host::NoHost));
    let open = |sid: u32| json!({ "type": "l2-open", "sid": sid, "host": "127.0.0.1", "rport": 9 });
    assert!(matches!(
        mux.accept_control(&open(ours(5)), false).await,
        crate::l2::OpenVerdict::Ignore
    ));
    assert!(!mux.has_stream(ours(5)).await);
    assert!(!matches!(
        mux.accept_control(&open(theirs(5)), false).await,
        crate::l2::OpenVerdict::Ignore
    ));
}

#[tokio::test]
async fn pty_open_in_our_half_is_ignored() {
    use crate::shell::admit::{admit_pty_open, ShellAdmission, ShellAdmissionConfig};
    let t = Recording::new();
    let (mut c, _far, _dir) = conn(t.clone()).await;
    let cfg = ShellAdmissionConfig { serving: true };
    let open = |sid: u32| json!({ "type": "pty-open", "sid": sid, "cols": 80, "rows": 24 });
    let ours_verdict = admit_pty_open(&mut c, PID, &open(ours(9)), &cfg, || false).await;
    assert!(matches!(ours_verdict, ShellAdmission::Ignored));
    assert!(t.sent().is_empty());
    let theirs_verdict = admit_pty_open(&mut c, PID, &open(theirs(9)), &cfg, || false).await;
    assert!(!matches!(theirs_verdict, ShellAdmission::Ignored), "the peer's half reaches the gate");
}

#[tokio::test]
async fn exec_open_in_our_half_is_ignored() {
    use crate::shell::admit::{admit_exec_open, ShellAdmission, ShellAdmissionConfig};
    let t = Recording::new();
    let (mut c, _far, _dir) = conn(t.clone()).await;
    let cfg = ShellAdmissionConfig { serving: true };
    let open = |sid: u32, err_sid: u32| {
        json!({ "type": "exec-open", "sid": sid, "err_sid": err_sid, "argv": ["/bin/true"] })
    };
    for (sid, err_sid) in [(ours(3), theirs(4)), (theirs(3), ours(4))] {
        let v = admit_exec_open(&mut c, PID, &open(sid, err_sid), &cfg).await;
        assert!(matches!(v, ShellAdmission::Ignored), "sid {sid:#x} err_sid {err_sid:#x}");
    }
    assert!(t.sent().is_empty());
    let v = admit_exec_open(&mut c, PID, &open(theirs(3), theirs(4)), &cfg).await;
    assert!(!matches!(v, ShellAdmission::Ignored), "the peer's half reaches the gate");
}

#[cfg(feature = "mount-server")]
#[tokio::test]
async fn mount_open_in_our_half_is_ignored() {
    let t = Recording::new();
    let (mut c, _far, dir) = conn(t.clone()).await;
    let mut muxes = MuxMap::new();
    let open = |sid: u32| json!({ "type": "mount-open", "sid": sid, "root": "." });
    let h = crate::mount::handle_mount_open(&mut c, PID, &open(ours(11)), &mut muxes, dir.path()).await;
    assert!(h.is_none());
    assert!(t.sent().is_empty(), "nothing is answered for a sid the peer cannot name");
    assert!(muxes.is_empty(), "nothing is registered");
    let h = crate::mount::handle_mount_open(&mut c, PID, &open(theirs(11)), &mut muxes, dir.path()).await;
    assert!(h.is_none());
    assert!(
        t.sent().iter().any(|m| m["type"] == "l2-close" && m["sid"] == theirs(11)),
        "the peer's half reaches the gate, which refuses by name"
    );
}

#[tokio::test]
async fn sync_open_in_our_half_is_ignored() {
    use crate::sync::{admit_sync_open, SyncAdmission};
    let t = Recording::new();
    let (mut c, _far, dir) = conn(t.clone()).await;
    let mut muxes = MuxMap::new();
    let open = |sid: u32| json!({ "type": "sync-open", "sid": sid, "root": "", "dry_run": true });
    let v = admit_sync_open(&mut c, PID, &open(ours(13)), &mut muxes, dir.path()).await;
    assert!(matches!(v, SyncAdmission::Ignored));
    assert!(t.sent().is_empty());
    let v = admit_sync_open(&mut c, PID, &open(theirs(13)), &mut muxes, dir.path()).await;
    assert!(!matches!(v, SyncAdmission::Ignored), "the peer's half reaches the next rule");
}

#[tokio::test]
async fn forward_open_in_our_half_is_never_parked() {
    use crate::l2::forward::{admit_forward_open, ForwardAdmission, ForwardConfig};
    let t = Recording::new();
    let (mut c, _far, _dir) = conn(t.clone()).await;
    let mut muxes = MuxMap::new();
    let allow = |_: &str, _: &str, _: u16| true;
    let cfg = ForwardConfig { l2_enabled: true, target_allowed: &allow };
    let open = |sid: u32| json!({ "type": "l2-open", "sid": sid, "host": "127.0.0.1", "rport": 9 });
    // No grant: both are denied by the gate; only the peer's half may be
    // parked for a later re-drive (it could become a real stream).
    match admit_forward_open(&mut c, PID, &open(ours(15)), &mut muxes, &cfg).await {
        ForwardAdmission::Denied(d) => assert!(d.park.is_none()),
        _ => panic!("expected a denial"),
    }
    match admit_forward_open(&mut c, PID, &open(theirs(15)), &mut muxes, &cfg).await {
        ForwardAdmission::Denied(d) => assert!(d.park.is_some()),
        _ => panic!("expected a denial"),
    }
}
