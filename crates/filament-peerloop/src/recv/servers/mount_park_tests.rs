//! A `mount-open` that meets a link proving its identity again is held for
//! the proof, as every other open is.
//!
//! Gate Suite, revoke gates (core-b), mount-revoke gate A on 8859366a: the
//! acceptor's link to the member moved in place onto direct QUIC, which
//! proves identity again from nothing. The member, whose own side of the new
//! path kept the key it had proven, sent its `mount-open` there before the
//! acceptor's proof came back. Exec, pty, forward, sync and ssh-sign opens
//! are parked for that proof (`park_on_deny`); the mount open was answered
//! at once, "mount refused: this device does not know yours", and the mount
//! never came up although the member held a folders grant.

use super::open_mount;
use crate::access_gate::test_store::TestMesh;
use crate::l2::{MuxMap, L2_SID_BASE};
use crate::recv::dispatch::{ParkKind, ParkedOpen};
use crate::recv::ports::{test_support, RecvEnv, RecvPorts, RecvStore};
use crate::shell_gate::link_fixture::{conn_with, link, StoreHost, PID};
use anyhow::Result;
use async_trait::async_trait;
use filament_cap::capability::{BindingStrength, IdentityState};
use filament_id::DeviceCert;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use crate::l2::peer_sid_tests::Recording;
use std::sync::Arc;

fn key() -> [u8; 32] {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap().public_key().as_ref().try_into().unwrap()
}

/// A device store that holds one device's record, as the acceptor's held
/// the member's from its enrolment.
struct Knows([u8; 32]);

#[async_trait]
impl RecvStore for Knows {
    fn devices_touch(&self, n: &str, v6: Option<std::net::Ipv6Addr>, v4: Option<std::net::Ipv4Addr>) {
        test_support::NoStore.devices_touch(n, v6, v4)
    }
    fn devices_remove(&self, n: &str) -> Result<()> {
        test_support::NoStore.devices_remove(n)
    }
    fn devices_store(&self, n: &str, s: &str) -> Result<String> {
        test_support::NoStore.devices_store(n, s)
    }
    fn devices_store_new(&self, n: &str, s: &str, by: Option<&str>) -> Result<String> {
        test_support::NoStore.devices_store_new(n, s, by)
    }
    fn device_was_introduced(&self, n: &str) -> bool {
        test_support::NoStore.device_was_introduced(n)
    }
    fn devices_sweep_lapsed(&self, now: u64) -> usize {
        test_support::NoStore.devices_sweep_lapsed(now)
    }
    fn devices_upsert_atomic(
        &self,
        n: &str,
        s: Option<&str>,
        c: Option<&DeviceCert>,
        caps: Option<&[String]>,
        scope: Option<u8>,
        user: Option<&str>,
        delegated: Option<(&[String], u64, u64, u64)>,
        reanchor: bool,
    ) -> Result<String> {
        test_support::NoStore.devices_upsert_atomic(n, s, c, caps, scope, user, delegated, reanchor)
    }
    fn promote_provisional_identity(&self, n: &str, c: &DeviceCert, scope: u8) -> Result<()> {
        test_support::NoStore.promote_provisional_identity(n, c, scope)
    }
    fn mark_lapsed_now(&self, d: &[u8; 32]) -> Option<String> {
        test_support::NoStore.mark_lapsed_now(d)
    }
    fn sanitize_device_name(&self, n: &str) -> String {
        test_support::NoStore.sanitize_device_name(n)
    }
    fn devices_find_by_device_pub(&self, d: &[u8; 32]) -> Option<Value> {
        (*d == self.0).then(|| json!({ "name": "bravo", "deviceKey": hex::encode(d) }))
    }
}

struct Rig {
    mesh: TestMesh,
    peer: [u8; 32],
    share: std::path::PathBuf,
}

impl Rig {
    /// This device and a member granted folders on it.
    fn new() -> Rig {
        let peer = key();
        let mesh = TestMesh::new(key(), &[peer]);
        mesh.grant(peer, tunlion_objects::Verb::Folders);
        let share = mesh.dir.join("share");
        std::fs::create_dir_all(&share).unwrap();
        Rig { mesh, peer, share }
    }

    fn ports(&self) -> RecvPorts {
        RecvPorts::new(
            Arc::new(test_support::NoIdentity),
            Arc::new(Knows(self.peer)),
            Box::new(test_support::NoServers),
            Box::new(test_support::NoDaemon),
            Arc::new(test_support::NoPrompt),
            Box::new(test_support::NoPty),
            Arc::new(crate::present::NoScreen),
            RecvEnv::default(),
        )
    }

    /// The link to the member over `t`: `proven` as before the move, else
    /// just moved in place, proving its identity again, with the key the
    /// replaced path had proven kept for that proof.
    async fn conn(&self, t: Arc<Recording>, proven: bool) -> (crate::conn::Conn, tokio::net::TcpStream) {
        let host: Arc<dyn crate::host::HostServices> =
            Arc::new(StoreHost { dir: self.mesh.dir.clone(), me: self.mesh.me });
        let mut l = link(host.clone(), Some(self.peer), None);
        l.transport = Some(t);
        if !proven {
            l.identity_device_pub = None;
            l.identity_binding = BindingStrength::None;
            l.identity_state = IdentityState::Pending;
            l.verified_name = None;
        }
        let generation = l.generation;
        let (mut conn, far) = conn_with(host, l).await;
        if !proven {
            conn.resil.reproving.insert(PID.to_string(), (self.peer, generation));
        }
        (conn, far)
    }
}

const SID: u32 = L2_SID_BASE | 0x4000_0011;

fn open() -> Value {
    json!({ "type": "mount-open", "sid": SID, "root": "." })
}

fn refusals(t: &Recording) -> Vec<Value> {
    t.sent().into_iter().filter(|m| m["type"] == "l2-close").collect()
}

#[tokio::test]
async fn a_mount_open_while_the_link_proves_again_is_held_for_the_proof() {
    let rig = Rig::new();
    let t = Recording::new();
    let (mut conn, _far) = rig.conn(t.clone(), false).await;
    let mut parked: Vec<ParkedOpen> = Vec::new();
    let served = open_mount(&rig.ports(), &crate::host::NoHost, &mut conn, PID, &open(), &mut MuxMap::new(), &rig.share, &mut parked).await;
    assert!(served.is_none(), "nothing is served before the proof");
    assert_eq!(refusals(&t), Vec::<Value>::new(), "the open was refused, not held for the proof");
    assert_eq!(parked.len(), 1, "the open is held");
    assert_eq!(parked[0].kind, ParkKind::Mount);
    assert_eq!(parked[0].device_pub, rig.peer, "held for the key the replaced path had proven");
    assert_eq!(parked[0].sid, SID);
}

/// The same open once the link has proven the key is served: the hold is the
/// only thing the proving link changes.
#[tokio::test]
async fn the_same_open_on_the_proven_link_is_served() {
    let rig = Rig::new();
    let t = Recording::new();
    let (mut conn, _far) = rig.conn(t.clone(), true).await;
    let mut parked: Vec<ParkedOpen> = Vec::new();
    let served = open_mount(&rig.ports(), &crate::host::NoHost, &mut conn, PID, &open(), &mut MuxMap::new(), &rig.share, &mut parked).await;
    assert!(served.is_some(), "a folders grant serves the mount: {:?}", t.sent());
    assert!(parked.is_empty());
    assert!(t.sent().iter().any(|m| m["type"] == "mount-open-ack" && m["sid"] == SID), "{:?}", t.sent());
}

/// A link with no key to prove (nothing proven on the path it replaced) has
/// nothing a hold could bind to: the refusal is answered at once.
#[tokio::test]
async fn a_link_with_no_key_to_prove_is_refused_at_once() {
    let rig = Rig::new();
    let t = Recording::new();
    let (mut conn, _far) = rig.conn(t.clone(), false).await;
    conn.resil.reproving.clear();
    let mut parked: Vec<ParkedOpen> = Vec::new();
    let served = open_mount(&rig.ports(), &crate::host::NoHost, &mut conn, PID, &open(), &mut MuxMap::new(), &rig.share, &mut parked).await;
    assert!(served.is_none());
    assert!(parked.is_empty());
    let closes = refusals(&t);
    assert_eq!(closes.len(), 1, "{closes:?}");
    assert!(closes[0]["err"].as_str().unwrap_or("").contains("does not know yours"), "{closes:?}");
}

/// The one path that answers a `mount-open`: `open_mount`, which holds a
/// refusal a proof could overturn before answering it. A second caller of
/// the admission, or a second place that answers its refusal, would refuse
/// without that hold, as the gate A failure did.
#[test]
fn a_mount_open_is_answered_only_through_open_mount() {
    let mut found = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        // Test files drive the admission directly, this one included.
        if rel.ends_with("_tests.rs") || rel.contains("/tests/") {
            continue;
        }
        let code = tunlion_source_scan::production(&text);
        for needle in ["handle_mount_open(", ".refuse(conn)"] {
            if code.contains(needle) {
                found.push(format!("{rel}: {needle}"));
            }
        }
    }
    found.sort();
    assert_eq!(
        found,
        [
            "crates/filament-peerloop/src/mount/mod.rs: handle_mount_open(",
            "crates/filament-peerloop/src/recv/servers.rs: .refuse(conn)",
            "crates/filament-peerloop/src/recv/servers.rs: handle_mount_open(",
        ],
        "a mount-open answered outside recv::servers::open_mount"
    );
}
