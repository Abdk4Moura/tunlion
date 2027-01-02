use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use filament_transport::clock;
use filament_transport::net::Transport;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use crate::control::ControlStream;
use tokio::sync::{mpsc, oneshot};

use crate::conn::Conn;
use crate::control::{Req, ReqKind};
use crate::driver::{Cancellation, DriverOutcome, Engine};
use crate::host::{HostServices, Level, LogSink, Tone};
use crate::recv::dispatch::{drive, RecvCleanup};
use crate::recv::ports::test_support::{NoDaemon, NoIdentity, NoPrompt, NoPty, NoServers};
use crate::recv::ports::{CertRenewal, RecvDaemon, RecvEnv, RecvIdentity, RecvPorts, RecvStore};
use crate::recv::report::RecvReport;
use crate::sim::assertions::{record_sometimes, reset_assertions, take_assertions, AssertionReport};
use crate::sim::fleet::{SimFleet, SimFleetMember};
use crate::sim::net::{Fault, NetTraceEvent, SimNetwork};
use crate::sim::oneshot::OneShot;
pub use crate::sim::sender::SimSend;
use crate::sim::store::{SimDisk, SimStore};
use crate::sim::semantic::{
    ProtoEvent, SemanticAction, SemanticFault, SemanticTrigger, StateEdge, StateTransition,
};
use crate::sim_rt;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SimMutant {
    #[default]
    None,
    /// Planted canary: stalls inline if CapStatus runs during signaling blackhole.
    CanaryOnBlackholeStatus,
    /// In-process mirror of pre-#729 inline heartbeat stall when blackhole spans silence threshold.
    Pre729InlineHeartbeat,
    /// Noise-sensitive bug masked when partitions co-occur during restart+blackhole.
    NoiseSensitiveRestartInBlackhole,
    /// Timer-edge bug near 15s / 30s silence boundaries combined with CapStatus near timer edges.
    TimerEdgeSilenceBoundary,
    /// Simulates the send-reconnect bug dropping post-heal reconnects (caught by Tier-1 oracle).
    PostHealDroppedReconnect,
    /// Simulates a signaling-reorder glare bug violating Establishment I1 role order.
    ReorderGlareViolation,
}

#[derive(Debug, Clone)]
pub struct NodeSpec {
    pub name: String,
    pub uid: String,
    /// Paired peer records visible to this node: `(peer_name, shared_secret)`.
    pub peers: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct ScheduledFault {
    pub at_ms: u64,
    pub fault: Fault,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimTraceEntry {
    pub at_ms: u64,
    pub node: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct CapStatusResult {
    pub at_ms: u64,
    pub node: String,
    pub latency_ms: u64,
    pub response: Value,
}

#[derive(Debug, Clone)]
pub struct SimOutcome {
    pub seed: u64,
    pub trace_hash: u64,
    pub events: Vec<SimTraceEntry>,
    pub net_events: Vec<NetTraceEvent>,
    pub budget_violations: Vec<String>,
    pub cap_status_results: Vec<CapStatusResult>,
    pub exec_results: Vec<CapStatusResult>,
    pub list_warm_results: Vec<CapStatusResult>,
    /// `(node, at_ms, holds the owner's rename)` for each `store_probes` entry.
    pub store_probe_results: Vec<(String, u64, bool)>,
    /// `(node, at_ms, node holds a removal naming itself)` for each `removal_probes` entry.
    pub removal_probe_results: Vec<(String, u64, bool)>,
    /// Per `l3_queries` entry: the peers this node holds an admitted overlay
    /// route for (the control-plane decision, no packets).
    pub l3_routes: Vec<L3Routes>,
    pub telemetry: sim_rt::SimTelemetry,
    pub assertions: AssertionReport,
    pub state_edges: BTreeSet<StateEdge>,
    pub state_transitions: Vec<StateTransition>,
    pub link_events: Vec<crate::sim::link_trace::LinkEvent>,
    /// What this run put on the real disk (inboxes, access stores), kept
    /// while the outcome is, so a test can read a stored file.
    pub world_dir: Arc<WorldDir>,
}

/// The one directory a world run keeps on the real disk: its inboxes and its
/// access stores, under a name no other run shares (this process, this run).
/// The real disk is outside the simulation: a fixed path is shared by every
/// world that names it, in this process and in any other test process on the
/// host, and what one leaves there (a partial file, a removed inbox) changes
/// what another logs, so the run does not replay. Inside the trace the
/// directory reads as `<world>`, so two runs of one world log the same lines
/// wherever their directories are. Removed when the last holder drops it.
#[derive(Debug)]
pub struct WorldDir {
    path: std::path::PathBuf,
}

impl WorldDir {
    fn new() -> Self {
        static RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "tunlion-sim-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        let _ = std::fs::create_dir_all(&path);
        Self { path }
    }

    /// The directory itself.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// A node's receive inbox.
    pub fn inbox(&self, node: &str) -> std::path::PathBuf {
        self.path.join(format!("inbox-{node}"))
    }

    /// A node's config directory holding its access store.
    fn access(&self, node: &str) -> std::path::PathBuf {
        self.path.join(format!("access-{node}"))
    }

    /// `line` as the trace records it: this directory as `<world>`.
    fn canonical(&self, line: &str) -> String {
        line.replace(&*self.path.to_string_lossy(), "<world>")
    }
}

impl Default for WorldDir {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WorldDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The overlay routes one node holds at one moment: the names of the peers the
/// receive loop admitted (`add_peer`), sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3Routes {
    pub at_ms: u64,
    pub node: String,
    pub peers: Vec<String>,
    /// `Signed::hash` calls the whole world has made up to this moment.
    pub hashes: u64,
    /// Transport resources held at this moment (`SimNetwork::live_transports`).
    pub transports: usize,
    /// The transports this node alone holds open.
    pub node_transports: usize,
}

#[derive(Clone, Default)]
pub struct SimConfig {
    pub seed: u64,
    pub duration_ms: u64,
    pub nodes: Vec<NodeSpec>,
    pub schedule: Vec<ScheduledFault>,
    pub restart_node: Option<(String, u64, u64)>,
    pub cap_status_queries: Vec<(String, u64)>,
    pub inline_stall_injection: Option<(u64, u64)>,
    pub mutant: SimMutant,
    pub quiet_logs: bool,
    pub semantic_faults: Vec<SemanticFault>,
    /// The wider world model: random server session ids, HTTP round trips and
    /// a channel binding on direct links (see `SimNetwork::with_options`).
    pub reach: bool,
    /// Every daemon is a member of one sim fleet (owner key, rendezvous secret,
    /// certified device key), so the fleet paths run as in production.
    pub fleet: bool,
    /// One-shot fleet dialers, each a fresh short-lived client.
    pub one_shot_dials: Vec<OneShotDial>,
    /// With `fleet`: the node that holds the owner signing key (a primary).
    /// It holds a device record for every other member, as enrollment left,
    /// and answers certificate renewal requests.
    pub fleet_primary: Option<String>,
    /// With `fleet`: members whose certificate is due for renewal, so their
    /// daemons ask a primary to re-sign it.
    pub renewal_due: Vec<String>,
    /// Files sent between daemons over their held link (see `sim::sender`).
    pub sends: Vec<SimSend>,
    /// With `fleet`: the daemons run the possession challenge on a link
    /// whose identity is not yet known (`identity-nonce-challenge`, answered
    /// with `identity-expose`), with the production checks. Off, the sim
    /// identity issues no challenge, as before.
    pub identity_proofs: bool,
    /// `exec` / warm-ping probes `(node, peer, at_ms)` routed via `warm_link_for`.
    pub exec_queries: Vec<(String, String, u64)>,
    /// `list-warm` status queries `(node, at_ms)` routed via `handle_list_warm`.
    pub list_warm_queries: Vec<(String, u64)>,
    /// With `fleet`: `(node, at_ms)`: the owner signs a rename of the OTHER
    /// members into `node`'s access store and `node`'s daemon is told, as the
    /// CLI does after any owner action (`access-sync`).
    pub owner_signs: Vec<(String, u64)>,
    /// With `fleet`: `(node, at_ms)`: does `node`'s access store hold the
    /// owner's rename yet? Answered in `SimOutcome::store_probe_results`.
    pub store_probes: Vec<(String, u64)>,
    /// With `fleet`: `(signer, victim, at_ms)`: the owner signs a removal of
    /// `victim` into `signer`'s access store and `signer`'s daemon is told.
    pub owner_removes: Vec<(String, String, u64)>,
    /// With `fleet`: `(signer, device, at_ms)`: the owner signs an enrolment of
    /// `device` into `signer`'s access store and `signer`'s daemon is told, so
    /// a device that announced before its membership arrived is judged again.
    pub owner_enrols: Vec<(String, String, u64)>,
    /// With `fleet`: `(node, at_ms)`: does `node`'s access store hold a
    /// removal naming `node`? Answered in `SimOutcome::removal_probe_results`.
    pub removal_probes: Vec<(String, u64)>,
    /// With `restart_node`: the name the node announces when it comes back
    /// (its presence and the name its fleet hello claims), keeping its own
    /// key: a returning device claiming another device's name.
    pub restart_announces: Option<String>,
    /// With `fleet`: every daemon runs the overlay control plane (it signs and
    /// verifies `l3-announce` and decides each peer's route) on a recording
    /// endpoint with no data plane. Off, no daemon has an overlay.
    pub l3: bool,
    /// With `fleet`: members that hold no certificate the owner signed (they
    /// joined by a code or a key), so their fleet hello never verifies.
    pub uncertified: Vec<String>,
    /// With `fleet`: devices another owner certified. They share the fleet's
    /// channel and secret but are no members of this mesh.
    pub foreign_owner: Vec<String>,
    /// With `fleet`: fleet members that are not started (an offline device
    /// still has its key, and the others still enrol it).
    pub fleet_extra: Vec<String>,
    /// With `fleet`: the members every access store enrols (the engine's
    /// members). `None` enrols every fleet member.
    pub enrolled: Option<Vec<String>>,
    /// With `fleet`: members that joined with a group join key, not enrolled
    /// by the owner: every access store holds the key and their redemption.
    pub key_joined: Vec<String>,
    /// With `fleet`: members the owner enrolled and then removed (the
    /// `Remove` object cuts the device everywhere).
    pub removed: Vec<String>,
    /// `(node, at_ms)`: record the overlay routes `node` holds, into
    /// `SimOutcome::l3_routes`.
    pub l3_queries: Vec<(String, u64)>,
    /// Keep peer transports half-open (`is_alive() == true`) on peer restart.
    pub half_open_on_restart: bool,
    /// Direct flap timings for this world. `None` uses the production rule;
    /// the fuzzer shortens the clock so a cooldown completes in one world.
    pub flap_params: Option<crate::link_manager::FlapParams>,
}

/// A one-shot dial of `target` starting at `at_ms` (see `sim::oneshot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneShotDial {
    pub at_ms: u64,
    pub target: String,
}

struct CapturingLog {
    node: String,
    sink: Arc<Mutex<Vec<SimTraceEntry>>>,
    quiet_logs: bool,
    world: Arc<WorldDir>,
}

impl LogSink for CapturingLog {
    fn debug(&self, line: &str) {
        self.push("debug", line);
    }

    fn trace(&self, _line: &str) {}

    fn say(&self, line: &str) {
        self.push("say", line);
    }

    fn critical(&self, line: &str) {
        self.push("critical", line);
    }

    fn paint(&self, _tone: Tone, s: &str) -> String {
        s.to_string()
    }

    fn glyph_ok(&self) -> &'static str {
        "ok"
    }

    fn glyph_warn(&self) -> &'static str {
        "!"
    }

    fn enabled(&self, level: Level) -> bool {
        !matches!(level, Level::Trace)
    }
}

impl CapturingLog {
    fn push(&self, level: &str, line: &str) {
        if self.quiet_logs && level != "critical" {
            return;
        }
        let mut g = self.sink.lock().unwrap_or_else(|e| e.into_inner());
        g.push(SimTraceEntry {
            at_ms: clock::now_ms(),
            node: self.node.clone(),
            message: format!("[{level}] {}", self.world.canonical(line)),
        });
    }
}

struct SimHost {
    peers: Vec<(String, String)>,
    ctl_slot: Arc<Mutex<Option<mpsc::UnboundedSender<Req>>>>,
    fleet_member: Option<Arc<SimFleetMember>>,
    /// The node's disk: a received file's fsync takes its write latency.
    disk: Arc<SimDisk>,
    /// This node's name, its fleet (when it is a member) and its store, for
    /// the owner roster a primary mints.
    node: String,
    fleet: Option<Arc<SimFleet>>,
    store: Arc<SimStore>,
    log: Arc<dyn LogSink>,
    /// This node's config directory, holding its access store (a fleet
    /// world only): every decision a daemon makes asks the access engine
    /// over that store, as production does after `setup`.
    access_dir: Option<std::path::PathBuf>,
    /// The overlay control plane, when the world runs one.
    meshes: Option<crate::sim::mesh::SimMeshes>,
}

impl SimHost {
    /// The device key this node's pairing with `label` holds: the key that
    /// device proves, which is its fleet certificate's in a fleet world. One
    /// device, one key, whichever way it is reached; a pairing under any
    /// other key is a record that disagrees with the device it names.
    fn peer_device_key(&self, label: &str) -> [u8; 32] {
        self.fleet
            .as_ref()
            .and_then(|f| f.member(label))
            .map(|m| m.device_pub())
            .unwrap_or_else(|| sim_device_key(label))
    }
}

/// The device key a sim node pairs under for the peer called `name`: a fixed
/// function of the name, so a run replays and two nodes agree on it.
pub fn sim_device_key(name: &str) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, format!("sim-device:{name}").as_bytes());
    let mut k = [0u8; 32];
    k.copy_from_slice(d.as_ref());
    k
}

/// The sim's fixed "now", so a run's bytes replay. It lies after any real wall
/// clock a run can see, so every certificate's expiry check passes.
const SIM_NOW: u64 = 4_000_000_000;

#[async_trait]
impl HostServices for SimHost {
    fn settings_get_str(&self, key: &str) -> Option<String> {
        match key {
            "network.transports" => Some("direct,relay".to_string()),
            "lan" => Some("0".to_string()),
            "tun-addr" if self.meshes.is_some() => Some("auto".to_string()),
            _ => None,
        }
    }

    #[cfg(feature = "mesh")]
    fn overlay_identity(&self) -> std::result::Result<filament_overlay::Identity, String> {
        self.fleet_member
            .as_ref()
            .map(|m| m.overlay_identity())
            .ok_or_else(|| "this host has no overlay key store".to_string())
    }

    #[cfg(feature = "mesh")]
    fn l3_start<'a>(
        &'a self,
        _cidr: &'a str,
        _mtu: u32,
        identity: Option<filament_overlay::Identity>,
        _mode: crate::mesh::L3Mode,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<Arc<dyn crate::mesh::MeshTunnel>, String>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let meshes = self.meshes.as_ref().ok_or("this host has no mesh overlay endpoint")?;
            let id = identity.ok_or("the sim overlay needs an identity")?;
            let m = crate::sim::mesh::SimMesh::new(id);
            meshes.set(&self.node, m.clone());
            Ok(m as Arc<dyn crate::mesh::MeshTunnel>)
        })
    }

    fn settings_get_bool(&self, _key: &str) -> bool {
        false
    }

    fn pairings(&self) -> Vec<crate::host::Pairing> {
        self.peers
            .iter()
            .map(|(label, secret)| crate::host::Pairing::bind(self.peer_device_key(label), secret.clone(), label.clone()))
            .collect()
    }

    fn is_self_uid(&self, my_uid: &str, peer_uid: Option<&str>) -> bool {
        peer_uid == Some(my_uid)
    }

    fn rejoin_unwarned(&self) -> Duration {
        Duration::from_secs(10)
    }

    fn relay_banner(&self) -> String {
        String::new()
    }

    fn relay_forbidden(&self) -> bool {
        false
    }

    fn channel_of(&self, secret: &str) -> String {
        crate::recv::store::channel_of(secret)
    }


    fn fleet_rv_present(&self) -> bool {
        self.fleet_member.is_some()
    }

    #[cfg(feature = "mesh")]
    fn config_dir(&self) -> std::path::PathBuf {
        self.access_dir.clone().unwrap_or_default()
    }

    fn device_pubkey_bytes(&self) -> Option<[u8; 32]> {
        self.fleet_member.as_ref().map(|m| m.device_pub())
    }

    /// The access engine decides at a trusted time. The sim fixes it, so a
    /// run replays; it lies inside every sim certificate's validity.
    fn now_secs(&self) -> u64 {
        SIM_NOW
    }

    fn overlay_pubkey(&self) -> std::result::Result<[u8; 32], String> {
        self.fleet_member
            .as_ref()
            .map(|m| m.device_pub())
            .ok_or_else(|| "this host has no overlay key store".to_string())
    }



    fn sync_received_file(&self, file: &std::fs::File) -> std::io::Result<()> {
        self.disk.file_sync();
        file.sync_all()
    }

    async fn serve_control(
        &self,
        tx: mpsc::UnboundedSender<Req>,
        ready: Option<oneshot::Sender<()>>,
    ) -> std::result::Result<(), String> {
        *self.ctl_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        if let Some(r) = ready {
            let _ = r.send(());
        }
        Ok(())
    }
}

struct SimIdentity {
    base: NoIdentity,
    node: String,
    fleet: Option<(Arc<SimFleet>, Arc<SimFleetMember>)>,
    store: Arc<SimStore>,
    log: Arc<dyn LogSink>,
    /// `SimConfig::identity_proofs`: run the possession challenge.
    proofs: bool,
    /// Challenge nonces are derived from this counter, so a run replays.
    nonce_seq: std::sync::atomic::AtomicU64,
    /// The production announce sequence over this node's store, opened when
    /// the node starts (before its loop), as the CLI daemon opens its own.
    announce_seq: Arc<filament_overlay::AnnounceSeq>,
    /// This node's config directory holding its access store (a fleet world).
    access_dir: Option<std::path::PathBuf>,
}

impl SimIdentity {
    /// The SHIPPED `DeviceStore` over this node's real access store: every
    /// membership answer (`mesh_standing`, `sibling_admissible`) is the one the
    /// daemon gives, not a copy of it. `None` in a world with no fleet.
    fn shipped_store(&self) -> Option<crate::recv::store::DeviceStore> {
        self.access_dir.as_ref().map(crate::recv::store::DeviceStore::open)
    }

    /// The fleet member this node is, when it runs possession proofs.
    fn prover(&self) -> Option<&(Arc<SimFleet>, Arc<SimFleetMember>)> {
        self.fleet.as_ref().filter(|_| self.proofs)
    }

    /// The durable side of a verified proof, as
    /// `IdentityService::record_exposed_identity`: one durable write of the
    /// provisional identity record on this node's disk, then the production
    /// principal rule over this node's records.
    fn record_exposed(&self, cert: &filament_id::DeviceCert) -> crate::recv::identity::ExposeRecord {
        self.store.write_provisional_identity();
        let Some((f, _)) = self.prover() else {
            return crate::recv::identity::ExposeRecord {
                principal_kind: filament_cap::capability::PrincipalKind::Delegated { caps: Vec::new() },
                deadline: 0,
                recognized: false,
            };
        };
        let recorded = self.store.name_for_pub(&cert.device_pub).is_some();
        // An index record carries no principal kind (`devices_upsert_atomic`).
        let records: Vec<Value> = if recorded {
            vec![serde_json::json!({ "deviceCert": cert.to_json() })]
        } else {
            Vec::new()
        };
        let (principal_kind, not_after, max_offline, last_seen) =
            crate::recv::store::principal_from_records(&records, cert, Some(&f.owner_pub()));
        let (deadline, _) = crate::recv::store::effective_principal_deadline(
            cert.expires,
            not_after,
            last_seen,
            max_offline,
        );
        // `DeviceStore::sibling_recognized`: a record, or the access store
        // holding the key as a member.
        let recognized = recorded || self.shipped_store().is_some_and(|s| s.sibling_admissible(&cert.device_pub, SIM_NOW));
        crate::recv::identity::ExposeRecord { principal_kind, deadline, recognized }
    }
}

#[async_trait]
impl RecvIdentity for SimIdentity {
    /// As `IdentityService::issue_proven_challenge_and_hold`: register the
    /// hold (deduped on a live one for the same transport), then send the
    /// challenge with a fresh nonce. Only with `identity_proofs`.
    async fn issue_proven_challenge_and_hold(
        &self,
        _: &Conn,
        pid: &str,
        t: &Arc<dyn Transport>,
        pending_proven: &Arc<Mutex<HashMap<String, (Arc<dyn Transport>, filament_transport::clock::Instant)>>>,
        identity_nonces: &mut HashMap<String, ([u8; 32], filament_transport::clock::Instant, [u8; 32])>,
    ) {
        let Some((_, m)) = self.prover() else { return };
        let now = filament_transport::clock::Instant::now();
        {
            let mut pend = pending_proven.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((held_t, deadline)) = pend.get(pid) {
                if now < *deadline && Arc::ptr_eq(held_t, t) {
                    return;
                }
            }
            pend.insert(
                pid.to_string(),
                (t.clone(), now + crate::recv::identity::PROVEN_CHALLENGE_DEADLINE),
            );
        }
        let n = self.nonce_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nonce: [u8; 32] = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(b"tunlion-sim-identity-nonce:");
            h.update(self.node.as_bytes());
            h.update(n.to_le_bytes());
            h.finalize().into()
        };
        let own = m.device_pub();
        identity_nonces.insert(pid.to_string(), (nonce, now, own));
        let challenge = serde_json::json!({
            "type": "identity-nonce-challenge",
            "nonce": hex::encode(nonce),
            "receiver_device_pub": hex::encode(own),
        });
        if t.send_control(&challenge).await.is_err() {
            self.log.say(&format!("l2: identity challenge to {pid} could NOT be sent"));
        }
    }

    /// As `IdentityService::respond_to_identity_challenge`: sign the
    /// production possession message with this member's device key and
    /// answer with `identity-expose`. Only with `identity_proofs`.
    async fn respond_to_identity_challenge(&self, t: &Arc<dyn Transport>, v: &Value, link_fps: Option<(String, String)>) {
        let Some((_, m)) = self.prover() else { return };
        let decode32 = |k: &str| -> Option<[u8; 32]> {
            hex::decode(v[k].as_str().unwrap_or_default()).ok()?.try_into().ok()
        };
        let (Some(nonce), Some(receiver)) = (decode32("nonce"), decode32("receiver_device_pub")) else {
            self.log.debug("identity challenge ignored: malformed nonce/receiver fields");
            return;
        };
        if receiver == m.device_pub() {
            let _ = t
                .send_control(&serde_json::json!({ "type": "identity-unavailable", "nonce": hex::encode(nonce) }))
                .await;
            return;
        }
        let cert = m.cert();
        let Some((ours, theirs)) = link_fps else {
            let _ = t
                .send_control(&serde_json::json!({ "type": "identity-unavailable", "nonce": hex::encode(nonce) }))
                .await;
            return;
        };
        let msg = crate::recv::identity::link_possession_message(&nonce, &ours, &theirs, &cert, &receiver);
        let sig = m.sign(&msg);
        if t
            .send_control(&crate::recv::identity::expose_answer(&nonce, &cert, &sig))
            .await
            .is_ok()
        {
            self.log.debug("identity challenge answered (identity-expose sent)");
        }
    }

    /// As `IdentityService::verify_identity_expose`: the production check,
    /// against this member's own device key. Only with `identity_proofs`.
    fn verify_identity_expose(
        &self,
        conn: &Conn,
        pid: &str,
        v: &Value,
        identity_nonces: &HashMap<String, ([u8; 32], filament_transport::clock::Instant, [u8; 32])>,
        link_fps: Option<(&str, &str)>,
    ) -> Option<filament_id::DeviceCert> {
        let (_, m) = self.prover()?;
        match crate::recv::identity::verify_expose(
            conn,
            pid,
            v,
            identity_nonces,
            Some(m.device_pub()),
            link_fps,
        ) {
            Ok(cert) => Some(cert),
            Err(why) => {
                self.log.debug(&format!("identity-expose dropped for {pid}: {why}"));
                None
            }
        }
    }

    fn record_exposed_identity(
        &self,
        _: &str,
        cert: &filament_id::DeviceCert,
    ) -> crate::recv::identity::ExposeRecord {
        self.record_exposed(cert)
    }

    fn store_provisional_identity(
        &self,
        _: &str,
        _: &filament_id::DeviceCert,
    ) -> Result<()> {
        Ok(())
    }

    fn load_provisional_identity(&self, name: &str) -> Option<filament_id::DeviceCert> {
        self.base.load_provisional_identity(name)
    }

    fn clear_provisional_identity(&self, name: &str) {
        self.base.clear_provisional_identity(name);
    }

    fn local_device_cert(&self) -> Option<filament_id::DeviceCert> {
        match &self.fleet {
            Some((_, m)) => Some(m.cert()),
            None => self.base.local_device_cert(),
        }
    }

    /// As production: a member that holds no owner key asks, while its
    /// certificate is due; a primary never asks.
    async fn maybe_request_cert_renewal(&self, conn: &Conn, pid: &str) {
        let Some((f, m)) = &self.fleet else { return };
        if f.is_primary(&self.node) || !m.renewal_due() {
            return;
        }
        if let Some(t) = conn.transport_of(pid) {
            let _ = t
                .send_control(&serde_json::json!({"type": "identity-cert-renew-request"}))
                .await;
        }
    }

    /// The owner side as `IdentityService::renew_device_cert`: the production
    /// decision (`renewal::owner_decides`) over this node's records, then one
    /// durable upsert of the renewed certificate on this node's disk.
    fn renew_device_cert(&self, device_pub: &[u8; 32]) -> CertRenewal {
        let Some((f, _)) = self.fleet.as_ref().filter(|(f, _)| f.is_primary(&self.node)) else {
            self.log
                .debug("  cert renewal declined: this device holds no owner signing key");
            return CertRenewal::Refused;
        };
        let name = self.store.name_for_pub(device_pub);
        let standing = crate::recv::renewal::Standing {
            known: name.is_some(),
            stored_device_pub: name.as_ref().map(|_| *device_pub),
            ..Default::default()
        };
        if let crate::recv::renewal::Decision::Refuse(why) =
            crate::recv::renewal::owner_decides(&standing, *device_pub)
        {
            self.log.debug(&format!("  cert renewal refused: {why}"));
            return CertRenewal::Refused;
        }
        let (Some(name), Some(fresh)) = (name, f.renew(device_pub)) else {
            self.log.debug("  cert renewal failed: could not sign");
            return CertRenewal::Unsigned;
        };
        let _ = self.store.devices_upsert_atomic(
            &name,
            None,
            Some(&fresh),
            None,
            None,
            None,
            None,
            false,
        );
        self.log.debug(&format!(
            "  renewed certificate for {}",
            hex::encode(device_pub).chars().take(8).collect::<String>()
        ));
        let deadline = fresh.expires;
        CertRenewal::Renewed { cert: fresh, deadline }
    }

    /// The requesting side as `IdentityService::adopt_renewed_cert`: the
    /// production check (`renewal::accept_renewal`), then one durable write
    /// of this device's certificate record.
    fn adopt_renewed_cert(&self, v: &Value) {
        let Some((_, m)) = &self.fleet else { return };
        let Some(fresh) = filament_id::DeviceCert::from_json(&v["cert"]) else {
            self.log.debug("  renewal ack carried no readable certificate");
            return;
        };
        let current = m.cert();
        if let Err(e) = crate::recv::renewal::accept_renewal(
            &current,
            &fresh,
            &current.user_pub,
            filament_id::now_secs(),
        ) {
            self.log.debug(&format!("  renewal rejected: {e}"));
            return;
        }
        self.store.write_local_cert_record();
        m.adopt(fresh);
        // Production also prints the time left, which reads the wall clock.
        self.log.debug("  certificate renewed");
    }

    async fn respond_to_auth_key_enroll_request(&self, conn: &mut Conn, pid: String, v: Value) {
        self.base
            .respond_to_auth_key_enroll_request(conn, pid, v)
            .await;
    }

    async fn handle_auth_key_enroll_response(&self, conn: &mut Conn, pid: String, v: Value) {
        self.base
            .handle_auth_key_enroll_response(conn, pid, v)
            .await;
    }

    fn gate_settle_ms(&self) -> u64 {
        self.base.gate_settle_ms()
    }

    fn hold_expired(&self, held: filament_transport::clock::Instant) -> bool {
        self.base.hold_expired(held)
    }

    async fn resend_identity_challenge(
        &self,
        t: &Arc<dyn Transport>,
        pid: &str,
        identity_nonces: &HashMap<String, ([u8; 32], filament_transport::clock::Instant, [u8; 32])>,
    ) -> bool {
        self.base
            .resend_identity_challenge(t, pid, identity_nonces)
            .await
    }

    fn device_name_for_pub(&self, device_pub: &[u8; 32]) -> Option<String> {
        self.store.name_for_pub(device_pub)
    }

    fn device_cert_revoked(&self, device_pub: &[u8; 32]) -> bool {
        self.base.device_cert_revoked(device_pub)
    }

    fn sibling_admissible(&self, device_pub: &[u8; 32], now: u64) -> bool {
        // The access store enrols every member of the sim fleet.
        match &self.fleet {
            Some(_) => self.shipped_store().is_some_and(|s| s.sibling_admissible(device_pub, now)),
            None => self.base.sibling_admissible(device_pub, now),
        }
    }

    fn owner_pub_for_resources(&self) -> Option<[u8; 32]> {
        self.base.owner_pub_for_resources()
    }

    fn reinvite_for(&self, device_pub: &[u8; 32]) -> Option<crate::refusal::Reinvite> {
        self.base.reinvite_for(device_pub)
    }

    fn reinvite_refusal(
        &self,
        refusal: crate::refusal::Refusal,
        device_pub: Option<&[u8; 32]>,
    ) -> crate::refusal::Refusal {
        self.base.reinvite_refusal(refusal, device_pub)
    }

    fn enroll_channel(&self, public_key: &[u8; 32]) -> String {
        self.base.enroll_channel(public_key)
    }

    fn is_armed(&self) -> bool {
        self.base.is_armed()
    }


    fn verify_depart(
        &self,
        device_pub: &[u8; 32],
        msg: &str,
        sig: &[u8; 64],
    ) -> std::result::Result<(), &'static str> {
        self.base.verify_depart(device_pub, msg, sig)
    }

    fn fleet_channel(&self) -> Option<String> {
        self.fleet.as_ref().map(|(f, _)| f.channel())
    }

    fn fleet_rv(&self) -> Option<String> {
        self.fleet.as_ref().map(|(f, _)| f.rv().to_string())
    }

    fn is_fleet_channel(&self, ch: &str) -> bool {
        !ch.is_empty() && self.fleet_channel().as_deref() == Some(ch)
    }

    fn make_fleet_hello(&self, cb: &[u8], name: &str) -> Result<Value> {
        match &self.fleet {
            // The production sequence rule over this node's disk.
            Some((_, m)) => {
                let seq = self.announce_seq.next();
                self.log.debug(&format!("sim: fleet-hello announce seq {seq}"));
                m.make_hello(seq, cb, name)
            }
            None => anyhow::bail!("sim identity has no fleet cert"),
        }
    }

    fn fleet_owner_pub(&self) -> Option<[u8; 32]> {
        self.fleet.as_ref().map(|(f, _)| f.owner_pub())
    }
}

struct SimDaemon {
    pid: u32,
    inner: NoDaemon,
}

#[async_trait]
impl RecvDaemon for SimDaemon {
    async fn warm_req(
        &mut self,
        conn: &Conn,
        muxes: &mut HashMap<String, Arc<crate::l2::Mux>>,
        tx: &mpsc::UnboundedSender<filament_transport::net::Ev>,
        req: Req,
    ) {
        // A sim sender rides the daemon's held link, as `tunlion send --to`
        // does (see sim::sender). Everything else stays unserved.
        if matches!(req.kind, ReqKind::SendLink { .. }) {
            crate::l2::warm_send::handle_warm_send(conn, req).await;
            return;
        }
        if matches!(req.kind, ReqKind::Ping { .. }) {
            crate::daemon_ctl::handle_warm_ping(conn, req).await;
            return;
        }
        self.inner.warm_req(conn, muxes, tx, req).await;
    }

    async fn list_warm(&mut self, req: Req, conn: &Conn) {
        crate::daemon_ctl::handle_list_warm(conn, req, None).await;
    }

    async fn mount(&mut self, req: Req, server: &str, relay: bool) {
        self.inner.mount(req, server, relay).await;
    }

    async fn unmount(&mut self, req: Req) {
        self.inner.unmount(req).await;
    }

    async fn list_mounts(&mut self, req: Req) {
        self.inner.list_mounts(req).await;
    }

    async fn mount_health(&mut self, req: Req) {
        self.inner.mount_health(req).await;
    }

    async fn mount_health_tick(&mut self, host: &dyn HostServices) {
        self.inner.mount_health_tick(host).await;
    }

    async fn warm_bootstrap(
        &mut self,
        conn: &Conn,
        tx: &mpsc::UnboundedSender<filament_transport::net::Ev>,
        req: Req,
    ) {
        self.inner.warm_bootstrap(conn, tx, req).await;
    }

    async fn complete_warm_bootstrap(&mut self, conn: &Conn, pid: &str, reply: &Value) {
        self.inner.complete_warm_bootstrap(conn, pid, reply).await;
    }

    fn reap_warm_bootstraps(&mut self, tx: &tokio::sync::mpsc::UnboundedSender<filament_transport::net::Ev>) {
        self.inner.reap_warm_bootstraps(tx);
    }

    fn revocation_reads(&self) -> Arc<dyn crate::recv::ports::RevocationReads> {
        self.inner.revocation_reads()
    }

    fn enroll_channel(&self, public_key: &[u8; 32]) -> String {
        self.inner.enroll_channel(public_key)
    }

    fn is_armed(&self) -> bool {
        self.inner.is_armed()
    }


    fn verify_depart(
        &self,
        device_pub: &[u8; 32],
        msg: &str,
        sig: &[u8; 64],
    ) -> std::result::Result<(), &'static str> {
        self.inner.verify_depart(device_pub, msg, sig)
    }

    fn fleet_share_root(&self) -> PathBuf {
        self.inner.fleet_share_root()
    }

    fn mark_daemon_ready(&mut self) {
        self.inner.mark_daemon_ready();
    }

    fn record_proxy(&self, bind: &str, port: u16) {
        self.inner.record_proxy(bind, port);
    }

    fn maybe_hint_local_wedge(&mut self, shown: &mut bool) {
        self.inner.maybe_hint_local_wedge(shown);
    }

    fn wg_usable(&self) -> bool {
        false
    }

    fn wg_peer_configured(&self, _peer_overlay: &str) -> bool {
        false
    }

    fn wg_withdraw_stale(&self) -> Vec<String> {
        Vec::new()
    }

    fn wg_local_offer(&self) -> Result<(String, u16)> {
        anyhow::bail!("sim daemon has no wg")
    }

    async fn wg_adopt_peer(
        &mut self,
        _: &str,
        _: &str,
        _: &str,
        _: u32,
        _: std::net::IpAddr,
        _: u16,
        _: &filament_transport::direct::wg_psk::WgPsk,
    ) -> Result<()> {
        Ok(())
    }

    fn subnet_enable(&mut self, _: &str, _: &[String], _: bool) -> Result<()> {
        Ok(())
    }

    async fn start_overlay_servers(&mut self, _: &dyn HostServices) -> Vec<String> {
        Vec::new()
    }

    fn daemon_alive(&self) -> Option<u32> {
        Some(self.pid)
    }

    async fn start_proxy(
        &mut self,
        _: &str,
        _: bool,
    ) -> std::result::Result<(u16, Vec<String>), String> {
        Err("sim daemon has no proxy".to_string())
    }

    fn sdnotify_ready(&self) {}
    fn sdnotify_status(&self, _: &str) {}
    fn sdnotify_watchdog(&self) {}
    fn request_reload(&mut self) {}
}

struct RunningNode {
    spec: NodeSpec,
    engine: Option<Engine<DriverOutcome<Result<()>>>>,
    ctl_slot: Arc<Mutex<Option<mpsc::UnboundedSender<Req>>>>,
}

fn build_recv_env(spec: &NodeSpec, pid: u32, announced: &str) -> RecvEnv {
    RecvEnv {
        display_name: announced.to_string(),
        uid: spec.uid.clone(),
        interactive_allowed: false,
        interactive_requested: false,
        config_name: Some(spec.name.clone()),
        consent_token: "sim".to_string(),
        direct_ok: true,
        quiet_window: Duration::from_secs(0),
        l2_forced: false,
        daemon_ready: true,
        pid,
        interactive_terminal: false,
        pair_grace: Duration::from_secs(5),
        fleet_offer_grace: Duration::from_secs(5),
        trace_throughput: false,
        fleet_hello_trace: None,
        supervised: true,
        loop_stall_secs: 60,
        stall_exit: None,
        remember_stored: Arc::new(AtomicBool::new(false)),
        delivery: Arc::new(Mutex::new(HashMap::new())),
    }
}

/// What a node keeps across a restart: its disk and device store, and its
/// fleet membership.
#[derive(Clone, Default)]
struct NodeState {
    /// This run's directory on the real disk.
    world: Arc<WorldDir>,
    stores: Arc<Mutex<BTreeMap<String, Arc<SimStore>>>>,
    fleet: Option<Arc<SimFleet>>,
    /// `SimConfig::identity_proofs`.
    identity_proofs: bool,
    /// Per node, the config directory holding its access store.
    access_dirs: Arc<Mutex<BTreeMap<String, std::path::PathBuf>>>,
    /// The overlay control plane's endpoints (`SimConfig::l3`).
    meshes: Option<crate::sim::mesh::SimMeshes>,
    /// `SimConfig::enrolled`.
    enrolled: Option<Vec<String>>,
    /// `SimConfig::key_joined`.
    key_joined: Vec<String>,
    /// `SimConfig::removed`.
    removed: Vec<String>,
    /// `SimConfig::restart_announces`.
    restart_announces: Option<String>,
}

impl NodeState {
    fn store(&self, net: &Arc<SimNetwork>, node: &str) -> Arc<SimStore> {
        self.stores
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(node.to_string())
            .or_insert_with(|| Arc::new(SimStore::new(net.disk(node))))
            .clone()
    }

    /// A fleet world's access store for `node`, as `tl setup --posture
    /// files` leaves it: the owner's genesis and mesh, every member enrolled
    /// with owner proof, and files granted to every member. Built once per
    /// node and run, in a directory of its own.
    fn access_dir(&self, node: &str) -> Option<std::path::PathBuf> {
        let fleet = self.fleet.as_ref()?;
        let me = fleet.member(node)?.device_pub();
        let mut dirs = self.access_dirs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(d) = dirs.get(node) {
            return Some(d.clone());
        }
        let dir = self.world.access(node);
        let built = (|| -> anyhow::Result<()> {
            use tunlion_objects::{owner_fingerprint, CredKind, Credential, Grant, GrantVerb, Grantee, Object, Signed, Target, Verb};
            std::fs::create_dir_all(&dir)?;
            let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::from_entropy(&[7u8; 16]);
            let sk = phrase.signing_key();
            let mut ps = crate::access_store::PersistentAccessStore::open(&dir)?;
            ps.set_root(owner_fingerprint(&sk.public_key()))?;
            let mut owner = |o: Object| -> anyhow::Result<()> {
                ps.insert_signed(&Signed::sign(o, sk.public_key(), |b| sk.sign(b).to_vec()))?;
                Ok(())
            };
            owner(Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: sk.public_key(), label: "paper".into(), held_on: None },
            })?;
            owner(Object::Mesh { window: 24 * 3600, until: None })?;
            for name in fleet.member_names().filter(|n| self.enrolled.as_ref().map_or(true, |e| e.contains(n))) {
                if let Some(m) = fleet.member(name) {
                    owner(Object::Enrol { device: m.device_pub(), until: None, name: Some(name.to_string()) })?;
                }
            }
            for name in &self.removed {
                if let Some(m) = fleet.member(name) {
                    owner(Object::Enrol { device: m.device_pub(), until: None, name: Some(name.to_string()) })?;
                    owner(Object::Remove { device: m.device_pub() })?;
                }
            }
            // Members that joined with a group join key: the owner's key
            // object, and each device's redemption recorded by an enrolled
            // device (a redemption counts while its recorder stays enrolled).
            if !self.key_joined.is_empty() {
                use ring::signature::KeyPair as _;
                let ak = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).expect("sim auth key");
                let key_id = [0x42u8; 8];
                owner(Object::AuthKey {
                    key_id,
                    public: ak.public_key().as_ref().try_into().expect("32 bytes"),
                    uses: None,
                    expires: SIM_NOW + 24 * 3600,
                    ephemeral: false,
                    groups: Vec::new(),
                    own: false,
                    name: None,
                })?;
            }
            drop(owner);
            if let Some(recorder) = fleet
                .member_names()
                .filter(|n| self.enrolled.as_ref().map_or(true, |e| e.contains(n)))
                .find_map(|n| fleet.member(n))
            {
                use ring::signature::KeyPair as _;
                let ak = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).expect("sim auth key");
                let key_id = [0x42u8; 8];
                for (nonce, name) in self.key_joined.iter().enumerate() {
                    let Some(m) = fleet.member(name) else { continue };
                    let (nonce, at) = (nonce as u64 + 1, SIM_NOW);
                    let proof: [u8; 64] = ak
                        .sign(&tunlion_objects::redeem_bytes(&key_id, &m.device_pub(), nonce, at))
                        .as_ref()
                        .try_into()
                        .expect("64 bytes");
                    let pk = tunlion_objects::PublicKey::ed25519(recorder.device_pub());
                    let redeem = Object::Redeem { key_id, device: m.device_pub(), nonce, at, proof };
                    ps.insert_signed(&Signed::sign(redeem, pk, |b| recorder.sign(b).to_vec()))?;
                }
            }
            let mut owner = |o: Object| -> anyhow::Result<()> {
                ps.insert_signed(&Signed::sign(o, sk.public_key(), |b| sk.sign(b).to_vec()))?;
                Ok(())
            };
            owner(Object::Grant(Grant { accounts: None,
                from: Grantee::All,
                verb: GrantVerb::Use(Verb::Files),
                target: Target::All,
                until: None,
                intro: None,
            }))?;
            ps.record_heard(SIM_NOW)?;
            ps.mark_setup_complete_and_activate(&me)?;
            Ok(())
        })();
        if built.is_err() {
            return None;
        }
        dirs.insert(node.to_string(), dir.clone());
        Some(dir)
    }

    /// The owner signs a rename of every other member into `node`'s store,
    /// as a CLI on that device would. False when the store cannot be written.
    fn sign_owner_rename(&self, node: &str) -> bool {
        let Some(fleet) = self.fleet.as_ref() else { return false };
        let Some(dir) = self.access_dir(node) else { return false };
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::from_entropy(&[7u8; 16]);
        let sk = phrase.signing_key();
        let Ok(mut ps) = crate::access_store::PersistentAccessStore::open(&dir) else { return false };
        for other in fleet.member_names().filter(|n| n.as_str() != node) {
            if let Some(m) = fleet.member(other) {
                let o = tunlion_objects::Object::Rename { device: m.device_pub(), name: format!("{other}-renamed"), at: SIM_NOW };
                if ps.insert_signed(&tunlion_objects::Signed::sign(o, sk.public_key(), |b| sk.sign(b).to_vec())).is_err() {
                    return false;
                }
            }
        }
        true
    }

    /// The owner signs the removal of `victim` into `node`'s store, as a CLI
    /// on that device would. False when the store cannot be written.
    fn sign_owner_removal(&self, node: &str, victim: &str) -> bool {
        let Some(fleet) = self.fleet.as_ref() else { return false };
        let Some(dir) = self.access_dir(node) else { return false };
        let Some(m) = fleet.member(victim) else { return false };
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::from_entropy(&[7u8; 16]);
        let sk = phrase.signing_key();
        let Ok(mut ps) = crate::access_store::PersistentAccessStore::open(&dir) else { return false };
        let o = tunlion_objects::Object::Remove { device: m.device_pub() };
        ps.insert_signed(&tunlion_objects::Signed::sign(o, sk.public_key(), |b| sk.sign(b).to_vec())).is_ok()
    }

    /// The owner signs the enrolment of `device` into `node`'s store, as a CLI
    /// on that device would. False when the store cannot be written.
    fn sign_owner_enrol(&self, node: &str, device: &str) -> bool {
        let Some(fleet) = self.fleet.as_ref() else { return false };
        let Some(dir) = self.access_dir(node) else { return false };
        let Some(m) = fleet.member(device) else { return false };
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::from_entropy(&[7u8; 16]);
        let sk = phrase.signing_key();
        let Ok(mut ps) = crate::access_store::PersistentAccessStore::open(&dir) else { return false };
        let o = tunlion_objects::Object::Enrol { device: m.device_pub(), until: None, name: Some(device.to_string()) };
        ps.insert_signed(&tunlion_objects::Signed::sign(o, sk.public_key(), |b| sk.sign(b).to_vec())).is_ok()
    }

    /// Does `node`'s store hold a removal naming `node` itself?
    fn holds_removal_of_itself(&self, node: &str) -> bool {
        let Some(fleet) = self.fleet.as_ref() else { return false };
        let Some(me) = fleet.member(node).map(|m| m.device_pub()) else { return false };
        let Some(dir) = self.access_dir(node) else { return false };
        let Ok(ps) = crate::access_store::PersistentAccessStore::open(&dir) else { return false };
        let held = ps.store().of_kind(tunlion_objects::Kind::Remove).any(|(_, s)| matches!(&s.object, tunlion_objects::Object::Remove { device } if *device == me));
        held
    }

    /// Does `node`'s store hold a rename the owner signed?
    fn holds_owner_rename(&self, node: &str) -> bool {
        let Some(dir) = self.access_dir(node) else { return false };
        let Ok(ps) = crate::access_store::PersistentAccessStore::open(&dir) else { return false };
        let held = ps.store().of_kind(tunlion_objects::Kind::Rename).next().is_some();
        held
    }

    fn fleet_member(&self, node: &str) -> Option<(Arc<SimFleet>, Arc<SimFleetMember>)> {
        let f = self.fleet.as_ref()?;
        Some((f.clone(), f.member(node)?))
    }
}

fn spawn_daemon(
    net: &Arc<SimNetwork>,
    spec: &NodeSpec,
    pid: u32,
    logs: Arc<Mutex<Vec<SimTraceEntry>>>,
    quiet_logs: bool,
    state: &NodeState,
    announced: &str,
) -> RunningNode {
    net.register_node_identity(&spec.name, &spec.uid);
    let store = state.store(net, &spec.name);
    let fleet = state.fleet_member(&spec.name);
    let access_dir = state.access_dir(&spec.name);
    let ctl_slot = Arc::new(Mutex::new(None));
    let tctx = net.node_context(&spec.name);
    let log: Arc<dyn LogSink> = Arc::new(CapturingLog {
        node: spec.name.clone(),
        sink: logs,
        quiet_logs,
        world: state.world.clone(),
    });
    let host: Arc<dyn HostServices> = Arc::new(SimHost {
        peers: spec.peers.clone(),
        ctl_slot: ctl_slot.clone(),
        fleet_member: fleet.as_ref().map(|(_, m)| m.clone()),
        disk: net.disk(&spec.name),
        node: spec.name.clone(),
        fleet: fleet.as_ref().map(|(f, _)| f.clone()),
        store: store.clone(),
        log: log.clone(),
        access_dir: access_dir.clone(),
        meshes: state.meshes.clone(),
    });
    let env = build_recv_env(spec, pid, announced);
    let ports = RecvPorts::new(
        Arc::new(SimIdentity {
            base: NoIdentity,
            node: spec.name.clone(),
            fleet,
            store: store.clone(),
            log: log.clone(),
            proofs: state.identity_proofs,
            nonce_seq: std::sync::atomic::AtomicU64::new(0),
            announce_seq: filament_overlay::AnnounceSeq::open(Box::new(
                crate::sim::store::SimSeqStore(store.clone()),
            )),
            access_dir,
        }),
        store,
        Box::new(NoServers),
        Box::new(SimDaemon {
            pid,
            inner: NoDaemon,
        }),
        Arc::new(NoPrompt),
        Box::new(NoPty),
        Arc::new(crate::present::NoScreen),
        env,
    );
    let dir = state.world.inbox(&spec.name);
    let cancel = Cancellation::default();
    // Every poll of the daemon future is "the loop is running" for the
    // blocking-time charge (sim_rt::LoopScoped).
    let engine = Engine::start(cancel, move |stop, readiness| crate::sim_rt::LoopScoped::new(async move {
        let mut cleanup = RecvCleanup::default();
        drive(
            "http://sim.local",
            None,
            dir,
            true,
            None,
            None,
            true,
            None,
            None,
            false,
            None,
            true,
            None,
            None,
            false,
            tctx,
            log,
            host,
            ports,
            RecvReport::new(),
            &stop,
            &readiness,
            &mut cleanup,
        )
        .await
    }));
    RunningNode {
        spec: spec.clone(),
        engine: Some(engine),
        ctl_slot,
    }
}

async fn send_ctl_req(
    node_name: &str,
    ctl_slot: &Arc<Mutex<Option<mpsc::UnboundedSender<Req>>>>,
    kind: ReqKind,
) -> Option<CapStatusResult> {
    let tx = ctl_slot.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
    let (client, server) = ControlStream::sim_pair();
    let req = Req { kind, sock: server };
    let start_ms = clock::now_ms();
    if tx.send(req).is_err() {
        return None;
    }
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    let mut reader = BufReader::new(client);
    let mut line = String::new();
    let read_res = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await;
    let latency_ms = clock::now_ms().saturating_sub(start_ms);
    let _ = reader.into_inner().shutdown().await;
    let val = match read_res {
        Ok(Ok(n)) if n > 0 => serde_json::from_str(line.trim()).unwrap_or(Value::Null),
        _ => Value::Null,
    };
    Some(CapStatusResult {
        at_ms: start_ms,
        node: node_name.to_string(),
        latency_ms,
        response: val,
    })
}

async fn send_cap_status(node_name: &str, ctl_slot: &Arc<Mutex<Option<mpsc::UnboundedSender<Req>>>>) -> Option<CapStatusResult> {
    send_ctl_req(node_name, ctl_slot, ReqKind::CapStatus).await
}

fn fnv1a64(events: &[SimTraceEntry], net_events: &[crate::sim::net::NetTraceEvent]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for e in events {
        for b in e.at_ms.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for b in e.node.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for b in e.message.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    for n in net_events {
        for b in n.at_ms.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for b in n.event.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

#[derive(Default)]
struct WorldTracker {
    blackhole_starts: BTreeMap<String, u64>,
    bh_silence_boundary_hit: bool,
    bh_healed_nodes: BTreeSet<String>,
    restarted_nodes: BTreeSet<String>,
    cap_status_results: Vec<CapStatusResult>,
    exec_results: Vec<CapStatusResult>,
    list_warm_results: Vec<CapStatusResult>,
    store_probe_results: Vec<(String, u64, bool)>,
    removal_probe_results: Vec<(String, u64, bool)>,
    l3_routes: Vec<L3Routes>,
    next_pid: u32,
}

fn apply_world_fault(
    net: &Arc<SimNetwork>,
    tracker: &Mutex<WorldTracker>,
    mutant: &SimMutant,
    f: Fault,
    at_ms: u64,
) {
    {
        let mut t = tracker.lock().unwrap_or_else(|e| e.into_inner());
        match &f {
            Fault::BlackholeSignaling { node, active: true } => {
                t.blackhole_starts.insert(node.clone(), at_ms);
            }
            Fault::BlackholeSignaling { node, active: false } => {
                if let Some(s) = t.blackhole_starts.remove(node) {
                    let dur = at_ms.saturating_sub(s);
                    if (25_000..=35_000).contains(&dur) {
                        record_sometimes("blackhole_boundary_silence");
                    }
                    if dur.abs_diff(15_000) <= 800 || dur.abs_diff(30_000) <= 800 {
                        t.bh_silence_boundary_hit = true;
                    }
                    if matches!(mutant, SimMutant::Pre729InlineHeartbeat) && dur >= 18_000 {
                        sim_rt::set_sim_inline_stall_ms(2_000);
                    }
                }
                t.bh_healed_nodes.insert(node.clone());
            }
            Fault::Impair { .. } | Fault::Partition { .. } => {
                if net.any_blackholed() || net.has_impair() || net.partition_count() > 0 {
                    record_sometimes("multi_fault_overlap");
                }
            }
            _ => {}
        }
    }
    net.apply_fault(f);
    if net.has_impair() && net.partition_count() > 0 {
        record_sometimes("impair_under_partition");
    }
}

async fn kill_world_node(
    net: &Arc<SimNetwork>,
    running: &Mutex<Vec<RunningNode>>,
    name: &str,
) {
    net.disconnect_node(name);
    let eng_and_slot = {
        let mut r = running.lock().unwrap_or_else(|e| e.into_inner());
        r.iter_mut()
            .find(|n| n.spec.name == name)
            .map(|n| (n.engine.take(), n.ctl_slot.clone()))
    };
    if let Some((maybe_eng, slot)) = eng_and_slot {
        if let Some(mut eng) = maybe_eng {
            let _ = eng.stop_within(Duration::from_secs(2)).await;
        }
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

#[allow(clippy::too_many_arguments)]
fn restart_world_node(
    net: &Arc<SimNetwork>,
    tracker: &Mutex<WorldTracker>,
    running: &Mutex<Vec<RunningNode>>,
    logs: &Arc<Mutex<Vec<SimTraceEntry>>>,
    mutant: &SimMutant,
    quiet_logs: bool,
    name: &str,
    state: &NodeState,
) {
    {
        let mut t = tracker.lock().unwrap_or_else(|e| e.into_inner());
        t.restarted_nodes.insert(name.to_string());
    }
    if net.any_blackholed() {
        record_sometimes("peer_restarted_during_blackhole");
        if net.partition_count() == 0 {
            record_sometimes("clean_restart_no_partition");
            if matches!(mutant, SimMutant::NoiseSensitiveRestartInBlackhole) {
                sim_rt::set_sim_inline_stall_ms(1_200);
            }
        }
    }
    let mut r = running.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = r.iter().position(|n| n.spec.name == name) {
        let spec = r[pos].spec.clone();
        let pid = {
            let mut t = tracker.lock().unwrap_or_else(|e| e.into_inner());
            let p = t.next_pid;
            t.next_pid += 1;
            p
        };
        let announced = state.restart_announces.clone().unwrap_or_else(|| spec.name.clone());
        r[pos] = spawn_daemon(net, &spec, pid, logs.clone(), quiet_logs, state, &announced);
    }
    net.record_proto_event(name, ProtoEvent::PeerRestarted);
}

async fn run_world_cap_status(
    net: &Arc<SimNetwork>,
    tracker: &Mutex<WorldTracker>,
    running: &Mutex<Vec<RunningNode>>,
    mutant: &SimMutant,
    name: &str,
    at_ms: u64,
) {
    if net.any_blackholed() {
        record_sometimes("cap_status_during_blackhole");
        if matches!(mutant, SimMutant::CanaryOnBlackholeStatus) {
            sim_rt::set_sim_inline_stall_ms(1_500);
        }
    }
    if matches!(mutant, SimMutant::TimerEdgeSilenceBoundary) {
        let status_near_edge = [15_000u64, 20_000, 30_000]
            .iter()
            .any(|t| at_ms.abs_diff(*t) <= 800);
        let bh_hit = tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .bh_silence_boundary_hit;
        if bh_hit && status_near_edge {
            sim_rt::set_sim_inline_stall_ms(1_200);
        }
    }
    net.record_proto_event(name, ProtoEvent::CapStatusQueried);
    let slot = {
        let r = running.lock().unwrap_or_else(|e| e.into_inner());
        r.iter()
            .find(|n| n.spec.name == name)
            .map(|n| n.ctl_slot.clone())
    };
    if let Some(slot) = slot {
        if let Some(res) = send_cap_status(name, &slot).await {
            tracker
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .cap_status_results
                .push(res);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_semantic_action(
    action: SemanticAction,
    delay_ms: u64,
    net: Arc<SimNetwork>,
    tracker: Arc<Mutex<WorldTracker>>,
    running: Arc<Mutex<Vec<RunningNode>>>,
    logs: Arc<Mutex<Vec<SimTraceEntry>>>,
    mutant: SimMutant,
    quiet_logs: bool,
    state: NodeState,
) {
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
    let now_ms = clock::now_ms();
    match action {
        SemanticAction::ApplyFault(f) => {
            apply_world_fault(&net, &tracker, &mutant, f, now_ms);
        }
        SemanticAction::HealBlackhole { node } => {
            apply_world_fault(
                &net,
                &tracker,
                &mutant,
                Fault::BlackholeSignaling {
                    node,
                    active: false,
                },
                now_ms,
            );
        }
        SemanticAction::QueryCapStatus { node } => {
            run_world_cap_status(&net, &tracker, &running, &mutant, &node, now_ms).await;
        }
        SemanticAction::RestartPeer { node, down_ms } => {
            kill_world_node(&net, &running, &node).await;
            if down_ms > 0 {
                tokio::time::sleep(Duration::from_millis(down_ms)).await;
            }
            restart_world_node(&net, &tracker, &running, &logs, &mutant, quiet_logs, &node, &state);
        }
    }
}

pub struct SimWorld;

impl SimWorld {
    pub fn run(config: SimConfig) -> SimOutcome {
        let mut seed_bytes = [0u8; 32];
        for (i, chunk) in seed_bytes.chunks_exact_mut(8).enumerate() {
            let mixed = config
                .seed
                .wrapping_add((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            chunk.copy_from_slice(&mixed.to_le_bytes());
        }
        let mut builder = tokio::runtime::Builder::new_current_thread();
        builder.enable_all().start_paused(true);
        #[allow(unexpected_cfgs)]
        #[cfg(tokio_unstable)]
        {
            let _ = &seed_bytes;
            builder.rng_seed(tokio::runtime::RngSeed::from_bytes(&seed_bytes));
        }
        let rt = builder.build().expect("sim current_thread runtime");

        rt.block_on(async move {
            clock::reset_sim_epoch();
            if config.reach {
                // Ids the logs print must replay too (see sim_ids).
                filament_transport::net::sim_ids::begin();
            }
            sim_rt::reset_sim_rng(config.seed);
            sim_rt::reset_sim_telemetry();
            reset_assertions();
            crate::owner_ask::link::reset_sim_state();
            crate::sim::link_trace::reset();
            sim_rt::set_sim_flap_params(config.flap_params);
            sim_rt::set_sim_blocking_inline(true);
            sim_rt::set_sim_watchdog_disabled(true);
            sim_rt::set_sim_inline_stall_ms(0);

            let net = SimNetwork::with_options(config.seed, config.mutant.clone(), config.reach);
            if config.half_open_on_restart {
                net.set_half_open_on_restart(true);
            }
            let node_state = NodeState {
                world: Arc::new(WorldDir::new()),
                identity_proofs: config.identity_proofs,
                stores: Default::default(),
                access_dirs: Default::default(),
                meshes: (config.fleet && config.l3).then(Default::default),
                enrolled: config.enrolled.clone(),
                key_joined: config.key_joined.clone(),
                removed: config.removed.clone(),
                restart_announces: config.restart_announces.clone(),
                fleet: if config.fleet {
                    let names: Vec<String> = config
                        .nodes
                        .iter()
                        .map(|n| n.name.clone())
                        .chain(config.fleet_extra.iter().cloned())
                        .collect();
                    Some(
                        SimFleet::with_roles(
                            config.seed,
                            &names,
                            config.fleet_primary.as_deref(),
                            &config.renewal_due,
                            &config.uncertified,
                            &config.foreign_owner,
                        )
                        .expect("sim fleet keys"),
                    )
                } else {
                    None
                },
            };
            // The primary holds a record for every other member, as
            // enrollment left it.
            if let (Some(f), Some(p)) = (&node_state.fleet, &config.fleet_primary) {
                let store = node_state.store(&net, p);
                for name in f.member_names().filter(|n| *n != p) {
                    if let Some(m) = f.member(name) {
                        store.seed_record(name, m.device_pub());
                    }
                }
            }
            let logs = Arc::new(Mutex::new(Vec::<SimTraceEntry>::new()));
            let tracker = Arc::new(Mutex::new(WorldTracker {
                next_pid: 1000,
                ..Default::default()
            }));

            let initial_running: Vec<RunningNode> = config
                .nodes
                .iter()
                .map(|spec| {
                    let pid = {
                        let mut t = tracker.lock().unwrap_or_else(|e| e.into_inner());
                        let p = t.next_pid;
                        t.next_pid += 1;
                        p
                    };
                    spawn_daemon(&net, spec, pid, logs.clone(), config.quiet_logs, &node_state, &spec.name)
                })
                .collect();
            let running = Arc::new(Mutex::new(initial_running));
            let semantic_subtasks = Arc::new(Mutex::new(Vec::<tokio::task::JoinHandle<()>>::new()));

            let semantic_handle = if !config.semantic_faults.is_empty() {
                let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<(u64, String, ProtoEvent)>();
                net.attach_event_bus(ev_tx);
                let faults = config.semantic_faults.clone();
                let s_net = net.clone();
                let s_tracker = tracker.clone();
                let s_running = running.clone();
                let s_logs = logs.clone();
                let s_mutant = config.mutant.clone();
                let s_quiet = config.quiet_logs;
                let s_tasks = semantic_subtasks.clone();
                let s_state = node_state.clone();
                Some(tokio::spawn(async move {
                    let mut counts: BTreeMap<(Option<String>, ProtoEvent), u8> = BTreeMap::new();
                    let mut fired = vec![false; faults.len()];
                    while let Some((_at_ms, node, event)) = ev_rx.recv().await {
                        let c_node = counts
                            .entry((Some(node.clone()), event))
                            .and_modify(|v| *v = v.saturating_add(1))
                            .or_insert(1);
                        let node_count = *c_node;
                        let c_any = counts
                            .entry((None, event))
                            .and_modify(|v| *v = v.saturating_add(1))
                            .or_insert(1);
                        let any_count = *c_any;

                        for (idx, sf) in faults.iter().enumerate() {
                            if fired[idx] {
                                continue;
                            }
                            match &sf.trigger {
                                SemanticTrigger::OnEvent {
                                    node: tn,
                                    event: te,
                                    nth,
                                } => {
                                    if *te != event {
                                        continue;
                                    }
                                    let count = match tn {
                                        Some(want) if want == &node => node_count,
                                        Some(_) => continue,
                                        None => any_count,
                                    };
                                    if count == (*nth).max(1) {
                                        fired[idx] = true;
                                        let h = tokio::spawn(execute_semantic_action(
                                            sf.action.clone(),
                                            sf.delay_ms,
                                            s_net.clone(),
                                            s_tracker.clone(),
                                            s_running.clone(),
                                            s_logs.clone(),
                                            s_mutant.clone(),
                                            s_quiet,
                                            s_state.clone(),
                                        ));
                                        s_tasks.lock().unwrap_or_else(|e| e.into_inner()).push(h);
                                    }
                                }
                                SemanticTrigger::OnSilenceBoundary {
                                    node: bn,
                                    boundary_ms,
                                    jitter_ms,
                                } => {
                                    if event == ProtoEvent::SigBlackholeStarted && bn == &node {
                                        fired[idx] = true;
                                        let wait_ms = (*boundary_ms as i64 + *jitter_ms)
                                            .max(100) as u64
                                            + sf.delay_ms;
                                        let action = sf.action.clone();
                                        let check_node = bn.clone();
                                        let n2 = s_net.clone();
                                        let t2 = s_tracker.clone();
                                        let r2 = s_running.clone();
                                        let l2 = s_logs.clone();
                                        let m2 = s_mutant.clone();
                                        let st2 = s_state.clone();
                                        let h = tokio::spawn(async move {
                                            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                                            if n2.is_blackholed(&check_node) {
                                                execute_semantic_action(
                                                    action, 0, n2, t2, r2, l2, m2, s_quiet, st2,
                                                )
                                                .await;
                                            }
                                        });
                                        s_tasks.lock().unwrap_or_else(|e| e.into_inner()).push(h);
                                    }
                                }
                            }
                        }
                    }
                }))
            } else {
                None
            };

            // Build sorted timeline of scheduled events.
            enum Action {
                Fault(Fault),
                KillNode(String),
                RestartNode(String),
                QueryCapStatus(String),
                QueryExec(String, String),
                QueryListWarm(String),
                OwnerSigns(String),
                StoreProbe(String),
                OwnerRemoves(String, String),
                OwnerEnrols(String, String),
                RemovalProbe(String),
                QueryL3(String),
                InjectInlineStall(u64),
                OneShotDial(String),
                Send(SimSend),
            }
            let mut timeline: Vec<(u64, Action)> = config
                .schedule
                .iter()
                .map(|s| (s.at_ms, Action::Fault(s.fault.clone())))
                .collect();
            if let Some((ref name, kill_ms, restart_ms)) = config.restart_node {
                timeline.push((kill_ms, Action::KillNode(name.clone())));
                timeline.push((restart_ms, Action::RestartNode(name.clone())));
            }
            for (name, at_ms) in &config.cap_status_queries {
                timeline.push((*at_ms, Action::QueryCapStatus(name.clone())));
            }
            for (name, peer, at_ms) in &config.exec_queries {
                timeline.push((*at_ms, Action::QueryExec(name.clone(), peer.clone())));
            }
            for (name, at_ms) in &config.l3_queries {
                timeline.push((*at_ms, Action::QueryL3(name.clone())));
            }
            for (name, at_ms) in &config.list_warm_queries {
                timeline.push((*at_ms, Action::QueryListWarm(name.clone())));
            }
            for (name, at_ms) in &config.owner_signs {
                timeline.push((*at_ms, Action::OwnerSigns(name.clone())));
            }
            for (name, at_ms) in &config.store_probes {
                timeline.push((*at_ms, Action::StoreProbe(name.clone())));
            }
            for (signer, victim, at_ms) in &config.owner_removes {
                timeline.push((*at_ms, Action::OwnerRemoves(signer.clone(), victim.clone())));
            }
            for (signer, device, at_ms) in &config.owner_enrols {
                timeline.push((*at_ms, Action::OwnerEnrols(signer.clone(), device.clone())));
            }
            for (name, at_ms) in &config.removal_probes {
                timeline.push((*at_ms, Action::RemovalProbe(name.clone())));
            }
            if let Some((at_ms, stall_ms)) = config.inline_stall_injection {
                timeline.push((at_ms, Action::InjectInlineStall(stall_ms)));
            }
            for d in &config.one_shot_dials {
                timeline.push((d.at_ms, Action::OneShotDial(d.target.clone())));
            }
            for snd in &config.sends {
                timeline.push((snd.at_ms, Action::Send(snd.clone())));
            }
            let mut one_shots: Vec<tokio::task::JoinHandle<()>> = Vec::new();
            timeline.sort_by_key(|(at, _)| *at);

            let mut cursor_ms = 0u64;
            for (at_ms, action) in timeline {
                if at_ms > cursor_ms {
                    tokio::time::sleep(Duration::from_millis(at_ms - cursor_ms)).await;
                    cursor_ms = at_ms;
                }
                match action {
                    Action::Fault(f) => {
                        apply_world_fault(&net, &tracker, &config.mutant, f, at_ms);
                    }
                    Action::KillNode(name) => {
                        kill_world_node(&net, &running, &name).await;
                    }
                    Action::RestartNode(name) => {
                        restart_world_node(
                            &net,
                            &tracker,
                            &running,
                            &logs,
                            &config.mutant,
                            config.quiet_logs,
                            &name,
                            &node_state,
                        );
                    }
                    Action::QueryCapStatus(name) => {
                        run_world_cap_status(
                            &net,
                            &tracker,
                            &running,
                            &config.mutant,
                            &name,
                            at_ms,
                        )
                        .await;
                        cursor_ms = clock::now_ms();
                    }
                    Action::QueryExec(name, peer) => {
                        let slot = {
                            let r = running.lock().unwrap_or_else(|e| e.into_inner());
                            r.iter().find(|n| n.spec.name == name).map(|n| n.ctl_slot.clone())
                        };
                        if let Some(slot) = slot {
                            if let Some(res) = send_ctl_req(&name, &slot, ReqKind::Ping { peer }).await {
                                tracker.lock().unwrap_or_else(|e| e.into_inner()).exec_results.push(res);
                            }
                        }
                        cursor_ms = clock::now_ms();
                    }
                    Action::QueryListWarm(name) => {
                        let slot = {
                            let r = running.lock().unwrap_or_else(|e| e.into_inner());
                            r.iter().find(|n| n.spec.name == name).map(|n| n.ctl_slot.clone())
                        };
                        if let Some(slot) = slot {
                            if let Some(res) = send_ctl_req(&name, &slot, ReqKind::ListWarm).await {
                                tracker.lock().unwrap_or_else(|e| e.into_inner()).list_warm_results.push(res);
                            }
                        }
                        cursor_ms = clock::now_ms();
                    }
                    Action::OwnerSigns(name) => {
                        let slot = {
                            let r = running.lock().unwrap_or_else(|e| e.into_inner());
                            r.iter().find(|n| n.spec.name == name).map(|n| n.ctl_slot.clone())
                        };
                        if node_state.sign_owner_rename(&name) {
                            if let Some(slot) = slot {
                                let _ = send_ctl_req(&name, &slot, ReqKind::AccessSync).await;
                            }
                        }
                        cursor_ms = clock::now_ms();
                    }
                    Action::OwnerRemoves(signer, victim) => {
                        let slot = {
                            let r = running.lock().unwrap_or_else(|e| e.into_inner());
                            r.iter().find(|n| n.spec.name == signer).map(|n| n.ctl_slot.clone())
                        };
                        if node_state.sign_owner_removal(&signer, &victim) {
                            if let Some(slot) = slot {
                                let _ = send_ctl_req(&signer, &slot, ReqKind::AccessSync).await;
                            }
                        }
                        cursor_ms = clock::now_ms();
                    }
                    Action::OwnerEnrols(signer, device) => {
                        let slot = {
                            let r = running.lock().unwrap_or_else(|e| e.into_inner());
                            r.iter().find(|n| n.spec.name == signer).map(|n| n.ctl_slot.clone())
                        };
                        if node_state.sign_owner_enrol(&signer, &device) {
                            if let Some(slot) = slot {
                                let _ = send_ctl_req(&signer, &slot, ReqKind::AccessSync).await;
                            }
                        }
                        cursor_ms = clock::now_ms();
                    }
                    Action::RemovalProbe(name) => {
                        let held = node_state.holds_removal_of_itself(&name);
                        tracker.lock().unwrap_or_else(|e| e.into_inner()).removal_probe_results.push((name, at_ms, held));
                    }
                    Action::StoreProbe(name) => {
                        let held = node_state.holds_owner_rename(&name);
                        tracker.lock().unwrap_or_else(|e| e.into_inner()).store_probe_results.push((name, at_ms, held));
                    }
                    Action::QueryL3(name) => {
                        if let (Some(meshes), Some(f)) = (node_state.meshes.as_ref(), node_state.fleet.as_ref()) {
                            let mut peers: Vec<String> = meshes
                                .get(&name)
                                .map(|m| m.route_keys())
                                .unwrap_or_default()
                                .iter()
                                .filter_map(|k| f.name_of(k))
                                .collect();
                            peers.sort();
                            tracker
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .l3_routes
                                .push(L3Routes {
                                    at_ms,
                                    node_transports: net.live_transports_of(&name),
                                    node: name,
                                    peers,
                                    hashes: tunlion_objects::hash_count::get(),
                                    transports: net.live_transports(),
                                });
                        }
                    }
                    Action::InjectInlineStall(stall_ms) => {
                        sim_rt::set_sim_inline_stall_ms(stall_ms);
                    }
                    Action::Send(snd) => {
                        let slot = running
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .iter()
                            .find(|n| n.spec.name == snd.from)
                            .map(|n| n.ctl_slot.clone());
                        if let Some(slot) = slot {
                            let n = one_shots.len() + 1;
                            one_shots.push(tokio::spawn(crate::sim::sender::send(
                                net.clone(),
                                slot,
                                snd,
                                n,
                            )));
                        }
                    }
                    Action::OneShotDial(target) => {
                        if let Some(f) = node_state.fleet.as_ref() {
                            let n = one_shots.len() + 1;
                            record_sometimes("one_shot_dial");
                            one_shots.push(tokio::spawn(crate::sim::oneshot::dial(
                                net.clone(),
                                OneShot {
                                    name: format!("oneshot{n}"),
                                    uid: format!("uid-oneshot{n}"),
                                    target,
                                    fleet_rv: f.rv().to_string(),
                                },
                            )));
                        }
                    }
                }
            }

            if config.duration_ms > cursor_ms {
                tokio::time::sleep(Duration::from_millis(config.duration_ms - cursor_ms)).await;
            }

            if let Some(h) = semantic_handle {
                h.abort();
            }
            for h in one_shots {
                h.abort();
            }
            {
                let handles = std::mem::take(
                    &mut *semantic_subtasks.lock().unwrap_or_else(|e| e.into_inner()),
                );
                for h in handles {
                    h.abort();
                }
            }

            {
                let t = tracker.lock().unwrap_or_else(|e| e.into_inner());
                for (_n, start_ms) in &t.blackhole_starts {
                    if config.duration_ms.saturating_sub(*start_ms) >= 18_000
                        && matches!(config.mutant, SimMutant::Pre729InlineHeartbeat)
                    {
                        sim_rt::set_sim_inline_stall_ms(2_000);
                    }
                }
            }

            let final_nodes = std::mem::take(&mut *running.lock().unwrap_or_else(|e| e.into_inner()));
            for mut node in final_nodes {
                if let Some(mut eng) = node.engine.take() {
                    if let Ok(DriverOutcome::Returned(Err(e))) =
                        eng.stop_within(Duration::from_secs(2)).await
                    {
                        logs.lock().unwrap_or_else(|e| e.into_inner()).push(
                            SimTraceEntry {
                                at_ms: clock::now_ms(),
                                node: node.spec.name,
                                message: format!("[driver-err] {e:#}"),
                            },
                        );
                    }
                }
            }

            sim_rt::set_sim_inline_stall_ms(0);
            sim_rt::set_sim_watchdog_disabled(false);
            sim_rt::set_sim_blocking_inline(false);
            sim_rt::set_sim_flap_params(None);
            filament_transport::net::sim_ids::end();
            let events = logs.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let net_events = net.trace_events();
            let state_edges = net.state_edges();
            let state_transitions = net.state_transitions();
            let final_tracker = std::mem::take(&mut *tracker.lock().unwrap_or_else(|e| e.into_inner()));
            if !final_tracker.bh_healed_nodes.is_empty()
                && net_events
                    .iter()
                    .any(|e| e.event.starts_with("sig:connect:") || e.event.starts_with("direct:pair:"))
            {
                record_sometimes("signaling_healed_after_blackhole");
            }
            if !final_tracker.restarted_nodes.is_empty()
                && net_events.iter().any(|e| e.event.starts_with("sig:connect:"))
            {
                record_sometimes("reconnect_after_peer_restart");
            }

            {
                let stores = node_state.stores.lock().unwrap_or_else(|e| e.into_inner());
                for (node, _) in stores.iter() {
                    if !net.disk(node).take_loop_writes().is_empty() {
                        record_sometimes("slow_disk_write_on_loop");
                    }
                }
            }
            let budget_violations: Vec<String> = events
                .iter()
                .filter(|e| e.message.contains("LOOP-BUDGET-EXCEEDED"))
                .map(|e| format!("{}@{}ms: {}", e.node, e.at_ms, e.message))
                .collect();
            let trace_hash = fnv1a64(&events, &net_events);
            let telemetry = sim_rt::take_sim_telemetry();
            let assertions = take_assertions();

            SimOutcome {
                seed: config.seed,
                trace_hash,
                events,
                net_events,
                budget_violations,
                cap_status_results: final_tracker.cap_status_results,
                exec_results: final_tracker.exec_results,
                list_warm_results: final_tracker.list_warm_results,
                store_probe_results: final_tracker.store_probe_results,
                removal_probe_results: final_tracker.removal_probe_results,
                l3_routes: final_tracker.l3_routes,
                telemetry,
                assertions,
                state_edges,
                state_transitions,
                link_events: crate::sim::link_trace::take(),
                world_dir: node_state.world.clone(),
            }
        })
    }
}
