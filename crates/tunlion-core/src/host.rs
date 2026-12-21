//! The real host composition for a reduced Core engine.
//!
//! The identity/store/roster/depart facts are library implementations; this
//! module is the small host adapter around them. It does not copy a trust rule:
//! it forwards to `DeviceStore`, `IdentityService`, `EnrollmentService`,
//! `recv::roster` and `recv::membership`.
//!
//! A Core profile here serves the receive/transfer path and explicitly refuses
//! every absent server/daemon endpoint. Shell, folder and forward opens are
//! decided by the access engine like everywhere else.

use async_trait::async_trait;
use filament_id::{now_secs, DeviceCert};
use filament_peerloop::conn::Conn;
use filament_peerloop::control::Req;
use filament_peerloop::host::{
    DelegatedAccess, HostServices, LiveCut, LiveCutCause, LogSink, PersistedPrincipal,
};
use filament_peerloop::l2::Mux;
use filament_peerloop::recv::enrollment::EnrollmentService;
#[cfg(feature = "fleet")]
use filament_peerloop::recv::fleet_rv::FleetService;
use filament_peerloop::recv::identity::{ExposeRecord, IdentityService};
use filament_peerloop::recv::ports::{
    CertRenewal, RawMode, RecvDaemon, RecvIdentity, RecvPrompt, RecvServers,
};
use filament_peerloop::recv::store::{
    effective_principal_deadline, principal_revoked, DeviceStore, OverlayKey, PRINCIPAL_STATE_LAPSED,
    PRINCIPAL_STATE_REVOKED,
};
use filament_peerloop::recv::MeshTunnel;
use filament_transport::net::{Ev, Transport};
use crate::vpn::VpnState;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// The explicit settings a Core reads from its own config directory. No
/// `TUNLION_*` environment and no ambient path.
#[derive(Clone, Default)]
pub struct CoreSettings {
    values: HashMap<String, String>,
}

impl CoreSettings {
    pub fn load(root: &Path) -> std::io::Result<Self> {
        let raw = match std::fs::read_to_string(root.join("config")) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error),
        };
        let mut values = HashMap::new();
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(2, char::is_whitespace);
            let key = parts.next().expect("a non-empty line has a key");
            // A bare key is an explicit empty value, not a missing setting.
            // That distinction is what lets `start` reject `server` instead of
            // silently substituting the production endpoint.
            let value = parts.next().map(str::trim).unwrap_or("");
            values.insert(key.to_string(), value.to_string());
        }
        Ok(Self { values })
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.values.get(key).cloned()
    }

    pub fn bool(&self, key: &str) -> bool {
        self.get(key)
            .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes" | "on"))
    }

    pub fn u64(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(|v| v.parse().ok())
    }

    /// The persistent relay policy. `always` forces relay-only ICE; the default
    /// `auto` and `never` keep a direct-first policy (the reducer still decides
    /// whether relay fallback is allowed).
    pub fn relay_only(&self) -> bool {
        self.get("relay")
            .is_some_and(|value| value.eq_ignore_ascii_case("always"))
    }

    /// The transport-facing setting read. `prefer` is stored as a JSON
    /// order/strategy object; the transport wants its `o` value.
    pub fn setting(&self, key: &str, _peer: Option<&str>) -> Option<String> {
        let raw = self.values.get(key)?;
        if key == "prefer" {
            if let Ok(v) = serde_json::from_str::<Value>(raw) {
                if let Some(value) = v["o"].as_str() {
                    return Some(value.to_string());
                }
            }
        }
        Some(raw.clone())
    }

    /// The raw membership/interfaces JSON the transport expects.
    pub fn membership(&self, _peer: Option<&str>) -> String {
        self.values.get("interfaces").cloned().unwrap_or_default()
    }
}

fn trusted_owner_pub(store: &DeviceStore, overlay: &OverlayKey) -> Option<[u8; 32]> {
    let local = overlay.public_key_bytes().ok();
    store.owner_pub_for_resources(local.as_ref())
}

fn delegated_access_for(store: &DeviceStore, device_pub: &[u8; 32]) -> Option<DelegatedAccess> {
    let record = store.devices_find_by_device_pub(device_pub)?;
    let ceiling = filament_peerloop::recv::store::delegated_ceiling(&record)?;
    let cert_expires = filament_peerloop::recv::store::record_cert(&record)
        .map(|c| c.expires)
        .unwrap_or(0);
    let (mut deadline, _) = effective_principal_deadline(
        cert_expires,
        Some(record["principalExpires"].as_u64().unwrap_or(0)),
        record["lastSeen"].as_u64(),
        record["principalMaxOffline"].as_u64(),
    );
    if principal_revoked(&record) {
        deadline = 0;
    } else if record["principalState"].as_str() == Some(PRINCIPAL_STATE_LAPSED) {
        let at = record["lapsedAt"].as_u64().unwrap_or(0);
        if at < deadline {
            deadline = at;
        }
    }
    Some(DelegatedAccess { ceiling, deadline })
}


/// The host facts for one Core instance.
#[derive(Clone)]
pub struct CoreHost {
    root: PathBuf,
    store: DeviceStore,
    settings: CoreSettings,
    overlay: OverlayKey,
    control: Option<ControlSlot>,
    vpn: Arc<VpnState>,
}

/// The daemon engine's control channel, kept inside this process. No socket
/// is bound, so nothing outside the process can reach the engine through it;
/// the Core that started the engine holds the sender for its read-only calls
/// (`Core::probe` sends a `Ping` and nothing else).
#[derive(Clone, Default)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct ControlSlot(Arc<std::sync::Mutex<Option<mpsc::UnboundedSender<Req>>>>);

#[cfg_attr(not(unix), allow(dead_code))]
impl ControlSlot {
    fn hand_over(&self, tx: mpsc::UnboundedSender<Req>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    }

    /// The running loop's sender. `None` before a daemon engine served it, and
    /// once that loop has ended (its receiver is gone).
    pub(crate) fn sender(&self) -> Option<mpsc::UnboundedSender<Req>> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|tx| !tx.is_closed())
    }
}

/// This device's key at `path`, only when the file exists: asking for the
/// key never creates the identity. The one reader for the host's access
/// decisions (`device_pubkey_bytes`, `device_sign_bytes`) and the device view
/// (`devices::engine_grants`), so the two never disagree.
pub(crate) fn existing_device_key(path: &Path) -> Option<OverlayKey> {
    path.is_file().then(|| OverlayKey::new(path))
}

impl CoreHost {
    pub fn new(
        root: PathBuf,
        store: DeviceStore,
        settings: CoreSettings,
        overlay: OverlayKey,
    ) -> Self {
        Self {
            root,
            store,
            settings,
            overlay,
            control: None,
            vpn: Arc::new(VpnState::default()),
        }
    }

    /// Serve the engine's control requests into `slot` instead of refusing
    /// them. Only the Core's own daemon engine is composed this way.
    pub(crate) fn with_control(mut self, slot: ControlSlot) -> Self {
        self.control = Some(slot);
        self
    }

    /// Share the Core's VPN state with the engine host: the Android plan,
    /// exit-node choice and live L3 endpoint.
    pub(crate) fn with_vpn(mut self, vpn: Arc<VpnState>) -> Self {
        self.vpn = vpn;
        self
    }
}

#[async_trait]
impl HostServices for CoreHost {
    #[cfg(feature = "access-endpoints")]
    async fn connect_local_stream(&self, host: &str, port: u16) -> std::io::Result<tokio::net::TcpStream> {
        // Mechanism only. AccessDispatch selects this exact target from the
        // accepted AgreementEngine scope; reduced standing server ports still
        // refuse their absent endpoints.
        tokio::net::TcpStream::connect((host, port)).await
    }
    fn now_secs(&self) -> u64 {
        now_secs()
    }

    fn cert_for_key(&self, key: &[u8; 32]) -> Option<DeviceCert> {
        self.store.cert_for_key(key)
    }

    fn principal_ceiling_for_key(&self, key: &[u8; 32]) -> Option<Vec<String>> {
        self.store.ceiling_for_key(key)
    }

    fn proves_key_for_secret(&self, secret: &str) -> bool {
        self.store.proves_key_for_secret(secret)
    }

    fn pairing_proves_key(&self, key: &[u8; 32]) -> bool {
        self.store.pairing_proves_key(key)
    }

    fn pairing_revoked(&self, key: &[u8; 32]) -> bool {
        self.store.pairing_revoked(key, filament_peerloop::access_store::now_utc_secs())
    }

    fn revoked_keys(&self) -> std::collections::HashSet<[u8; 32]> {
        self.store.revoked_keys()
    }


    fn persisted_principal_for_cert(&self, cert: &DeviceCert) -> PersistedPrincipal {
        let owner = filament_peerloop::owner_authority::owner_pub(self.store.root());
        let (kind, not_after, max_offline, last_seen) = self
            .store
            .persisted_principal_for_cert(cert, owner.as_ref());
        PersistedPrincipal {
            kind,
            not_after,
            max_offline,
            last_seen,
        }
    }

    fn principal_deadline(
        &self,
        cert_expires: u64,
        not_after: Option<u64>,
        last_seen: Option<u64>,
        max_offline: Option<u64>,
    ) -> u64 {
        effective_principal_deadline(cert_expires, not_after, last_seen, max_offline).0
    }

    fn config_dir(&self) -> PathBuf {
        self.root.clone()
    }

    fn settings_get_str(&self, key: &str) -> Option<String> {
        if self.vpn.active() && key == "tun-addr" {
            // The VPN descriptor is the kernel endpoint; the engine starts the
            // overlay with it as soon as the Core starts. The platform mode
            // itself is the one overlay_mode decision (Android reports kernel
            // exactly while the descriptor is present).
            return Some("auto".to_string());
        }
        self.settings.setting(key, None)
    }

    fn settings_get_str_for(&self, key: &str, peer: Option<&str>) -> Option<String> {
        if self.vpn.active() && key == "accept-routes" {
            // The route capability in the signed ceiling still gates which
            // prefixes are installed; the VPN accepts routes so an exit node
            // chosen in the app takes effect without a link restart.
            return Some("true".to_string());
        }
        self.settings.setting(key, peer)
    }

    fn settings_get_bool(&self, key: &str) -> bool {
        self.settings.bool(key)
    }

    fn owner_pub(&self) -> Option<[u8; 32]> {
        filament_peerloop::owner_authority::owner_pub(&self.root)
    }

    fn create_inbox_dir(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)
    }

    fn pairings(&self) -> Vec<filament_peerloop::host::Pairing> {
        self.store.pairings()
    }

    fn pending_records(&self) -> Vec<(String, String)> {
        self.store.pending_records()
    }

    fn record_received_file(&self, record: &filament_peerloop::recv::store::ReceivedFileRecord) {
        // History is best-effort, like the CLI adapter. The verified completion
        // summary remains the synchronous receipt if the journal cannot write.
        if let Err(error) = filament_peerloop::recv::store::TransferStore::open(self.store.root())
            .record_received_file(record)
        {
            eprintln!("receive history could not be persisted: {error}");
        }
    }

    fn revoked_secrets(&self) -> std::collections::HashSet<String> {
        self.store.revoked_secrets()
    }

    fn is_self_uid(&self, my_uid: &str, peer_uid: Option<&str>) -> bool {
        peer_uid == Some(my_uid)
    }

    fn rejoin_unwarned(&self) -> Duration {
        Duration::from_secs(25)
    }

    fn relay_banner(&self) -> String {
        "relay".to_string()
    }

    fn relay_forbidden(&self) -> bool {
        false
    }

    fn channel_of(&self, secret: &str) -> String {
        filament_peerloop::recv::store::channel_of(secret)
    }


    fn fleet_rv_present(&self) -> bool {
        #[cfg(feature = "fleet")]
        {
            self.store.fleet_rv().is_some()
        }
        #[cfg(not(feature = "fleet"))]
        {
            false
        }
    }




    #[cfg(feature = "vpn")]
    fn hostname(&self) -> String {
        crate::Core::own_device_name(&self.root)
    }

    #[cfg(feature = "vpn")]
    fn overlay_identity(&self) -> Result<filament_overlay::Identity, String> {
        self.overlay.identity().map_err(|e| e.to_string())
    }

    #[cfg(feature = "vpn")]
    fn l3_start<'a>(
        &'a self,
        cidr: &'a str,
        mtu: u32,
        identity: Option<filament_overlay::Identity>,
        mode: filament_peerloop::mesh::L3Mode,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Arc<dyn MeshTunnel>, String>> + Send + 'a>,
    > {
        let root = self.root.clone();
        let vpn = self.vpn.clone();
        let seq = Arc::new(filament_overlay::announce_seq_for_path(&root.join("overlay.announce-seq")));
        let log: Arc<dyn LogSink> = crate::engine_log::engine_log(&root);
        let self_key = self.overlay.existing_public_key_bytes();
        let upstream = self.vpn.upstream_dns();
        Box::pin(async move {
            let access_root = root.clone();
            let opts = filament_peerloop::l3::L3Options {
                advertised_prefixes: Vec::new(),
                signaling_addrs: Vec::new(),
                log: log.clone(),
                next_seq: Arc::new(move || seq.next()),
                access: Arc::new(move || core_access_inputs(&access_root, self_key)),
                names_cache: Some(root.join("names-checked.json")),
                upstream_dns: upstream,
            };
            let l3 = filament_peerloop::l3::L3::start_with(cidr, mtu, identity, mode, opts)
                .await
                .map_err(|e| e.to_string())?;
            vpn.set_l3(l3.clone());
            Ok(l3 as Arc<dyn MeshTunnel>)
        })
    }

    #[cfg(feature = "vpn")]
    fn l3_state_report(&self, status_json: &str) {
        crate::engine_log::engine_log(&self.root).debug(&format!("  l3 state: {status_json}"));
    }

    fn device_pubkey_bytes(&self) -> Option<[u8; 32]> {
        existing_device_key(self.overlay.path())?.public_key_bytes().ok()
    }

    fn device_sign_bytes(&self, msg: &[u8]) -> Result<[u8; 64], String> {
        existing_device_key(self.overlay.path())
            .ok_or_else(|| "no device key".to_string())?
            .sign(msg)
            .map_err(|e| e.to_string())
    }

    fn cert_revoked_for(&self, device_pub: Option<&[u8; 32]>) -> bool {
        device_pub
            .map(|p| self.store.device_cert_revoked(p, filament_peerloop::access_store::now_utc_secs()))
            .unwrap_or(false)
    }

    fn cert_forgotten_for(&self, device_pub: Option<&[u8; 32]>) -> bool {
        device_pub
            .map(|p| {
                filament_peerloop::recv::store::RevocationStore::open(self.store.root())
                    .device_key_revoked(p, now_secs())
            })
            .unwrap_or(false)
    }

    fn delegated_access_for(&self, device_pub: &[u8; 32]) -> Option<DelegatedAccess> {
        delegated_access_for(&self.store, device_pub)
    }







    fn control_sock_path(&self) -> Option<PathBuf> {
        None
    }

    async fn serve_control(
        &self,
        tx: mpsc::UnboundedSender<Req>,
        ready: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<(), String> {
        // No socket: the loop's sender stays in this process, with the Core.
        let Some(slot) = &self.control else {
            return Err("this core profile serves no control socket".to_string());
        };
        slot.hand_over(tx);
        if let Some(ready) = ready {
            let _ = ready.send(());
        }
        Ok(())
    }

    #[cfg(not(feature = "access-endpoints"))]
    async fn connect_local_stream(
        &self,
        _host: &str,
        _port: u16,
    ) -> std::io::Result<tokio::net::TcpStream> {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "this core profile does not open local sockets on a peer's request",
        ))
    }

    fn live_session_cut(&self, idev: Option<&[u8; 32]>) -> Option<LiveCut> {
        let idev = idev?;
        // The forget block first: `device_cert_revoked` folds it in, and a
        // forgotten device must read "not recognized", not "device revoked".
        if filament_peerloop::recv::store::RevocationStore::open(self.store.root())
            .device_key_revoked(idev, now_secs())
        {
            return Some(LiveCut {
                cause: LiveCutCause::Forgotten,
                expires_at: None,
                reason: filament_peerloop::refusal::UNRECOGNIZED_REASON.to_string(),
            });
        }
        if self.store.device_cert_revoked(idev, filament_peerloop::access_store::now_utc_secs()) {
            return Some(LiveCut {
                cause: LiveCutCause::Revoked,
                expires_at: None,
                reason: "device revoked".to_string(),
            });
        }
        delegated_access_for(&self.store, idev)
            .filter(|access| access.expired(now_secs()))
            .map(|access| LiveCut {
                cause: LiveCutCause::Expired,
                expires_at: Some(access.deadline),
                reason: filament_peerloop::refusal::expired_reason(access.deadline),
            })
    }

    fn revoke_recheck_interval(&self) -> Duration {
        Duration::from_secs(5)
    }

    fn signaling_snapshot(&self) -> Value {
        Value::Null
    }

    fn report_signaling(&self, _health: &filament_peerloop::recv::signaling_health::Health) {}

    fn launch_report(
        &self,
        _server: &str,
        _dir: &Path,
        _relay: bool,
        _shell_user: Option<&str>,
        _no_proxy_fallback: bool,
    ) -> Value {
        json!({
            "server": _server,
            "dir": _dir.display().to_string(),
            "relay": _relay,
        })
    }
}

/// The host access inputs the L3 inbound gate reads, from this Core's explicit
/// config directory. A missing store fails closed; a corrupt store returns an
/// empty verified store so no peer is admitted.
#[cfg(feature = "vpn")]
fn core_access_inputs(root: &std::path::Path, self_key: Option<[u8; 32]>) -> filament_peerloop::l3::HostAccess {
    use filament_peerloop::access_store::PersistentAccessStore;
    let now_utc = filament_peerloop::access_store::now_utc_secs();
    if PersistentAccessStore::has_files(root) {
        return match PersistentAccessStore::open_shared(root) {
            Ok(ps) => filament_peerloop::l3::HostAccess {
                self_key,
                store: Some(ps.store_arc()),
                local: ps.local_state().clone(),
                now_utc,
            },
            Err(_) => filament_peerloop::l3::HostAccess {
                self_key,
                store: Some(Arc::new(tunlion_objects::Store::new([0u8; 32]))),
                now_utc,
                ..Default::default()
            },
        };
    }
    filament_peerloop::l3::HostAccess { self_key, now_utc, ..Default::default() }
}

/// The real `RecvIdentity` composition. All trust-bearing methods forward to
/// the library services. Fleet is composed only under the `fleet` feature; the
/// default Android/reduced profile refuses it by name.
pub struct CoreIdentity {
    store: DeviceStore,
    overlay: OverlayKey,
    identity: IdentityService,
    enrollment: EnrollmentService,
    #[cfg(feature = "fleet")]
    fleet: FleetService,
}

impl CoreIdentity {
    pub fn new(
        store: DeviceStore,
        overlay: OverlayKey,
        display_name: String,
        settle_ms: u64,
        log: Arc<dyn LogSink>,
    ) -> Self {
        let identity = IdentityService::new(
            store.clone(),
            overlay.clone(),
            display_name.clone(),
            settle_ms,
            log.clone(),
        );
        let enrollment =
            EnrollmentService::new(store.clone(), overlay.clone(), display_name.clone(), log);
        #[cfg(feature = "fleet")]
        let fleet = FleetService::new(
            store.clone(),
            overlay.clone(),
            store.root().join("overlay.announce-seq"),
            display_name.clone(),
            Vec::new(),
        );
        #[cfg(feature = "fleet")]
        fleet.reserve_announce_seq();
        Self {
            store,
            overlay,
            identity,
            enrollment,
            #[cfg(feature = "fleet")]
            fleet,
        }
    }

    fn trusted_owner(&self) -> Option<[u8; 32]> {
        trusted_owner_pub(&self.store, &self.overlay)
    }
}

#[async_trait]
impl RecvIdentity for CoreIdentity {
    async fn issue_proven_challenge_and_hold(
        &self,
        conn: &Conn,
        pid: &str,
        t: &Arc<dyn Transport>,
        pending_proven: &Arc<std::sync::Mutex<HashMap<String, (Arc<dyn Transport>, Instant)>>>,
        identity_nonces: &mut HashMap<String, ([u8; 32], Instant, [u8; 32])>,
    ) {
        self.identity
            .issue_proven_challenge_and_hold(conn, pid, t, pending_proven, identity_nonces)
            .await
    }
    async fn respond_to_identity_challenge(
        &self,
        t: &Arc<dyn Transport>,
        v: &Value,
        link_fps: Option<(String, String)>,
    ) {
        self.identity.respond_to_identity_challenge(t, v, link_fps).await
    }
    fn verify_identity_expose(
        &self,
        conn: &Conn,
        pid: &str,
        v: &Value,
        identity_nonces: &HashMap<String, ([u8; 32], Instant, [u8; 32])>,
        link_fps: Option<(&str, &str)>,
    ) -> Option<DeviceCert> {
        self.identity
            .verify_identity_expose(conn, pid, v, identity_nonces, link_fps)
    }
    fn record_exposed_identity(&self, pid: &str, cert: &DeviceCert) -> ExposeRecord {
        self.identity.record_exposed_identity(pid, cert)
    }
    fn store_provisional_identity(&self, name: &str, cert: &DeviceCert) -> anyhow::Result<()> {
        self.identity.store().store_provisional_identity(name, cert)
    }
    fn load_provisional_identity(&self, name: &str) -> Option<DeviceCert> {
        self.identity.store().load_provisional_identity(name)
    }
    fn clear_provisional_identity(&self, name: &str) {
        self.identity.store().clear_provisional_identity(name)
    }
    fn local_device_cert(&self) -> Option<DeviceCert> {
        self.identity.local_device_cert()
    }
    fn ephemeral_depart_frame(&self) -> Option<serde_json::Value> {
        self.identity.ephemeral_depart_frame()
    }
    async fn maybe_request_cert_renewal(&self, conn: &Conn, pid: &str) {
        self.identity.maybe_request_cert_renewal(conn, pid).await
    }
    fn renew_device_cert(&self, device_pub: &[u8; 32]) -> CertRenewal {
        self.identity.renew_device_cert(device_pub)
    }
    fn adopt_renewed_cert(&self, v: &Value) {
        self.identity.adopt_renewed_cert(v)
    }
    async fn respond_to_auth_key_enroll_request(&self, conn: &mut Conn, pid: String, v: Value) {
        self.enrollment
            .respond_to_auth_key_enroll_request(conn, pid, v)
            .await
    }
    async fn handle_auth_key_enroll_response(&self, conn: &mut Conn, pid: String, v: Value) {
        self.enrollment
            .handle_auth_key_enroll_response(conn, pid, v)
            .await
    }
    fn gate_settle_ms(&self) -> u64 {
        self.identity.gate_settle_ms()
    }
    fn hold_expired(&self, held: Instant) -> bool {
        held <= Instant::now()
    }
    async fn resend_identity_challenge(
        &self,
        t: &Arc<dyn Transport>,
        pid: &str,
        identity_nonces: &HashMap<String, ([u8; 32], Instant, [u8; 32])>,
    ) -> bool {
        self.identity
            .resend_identity_challenge(t, pid, identity_nonces)
            .await
    }
    fn device_name_for_pub(&self, device_pub: &[u8; 32]) -> Option<String> {
        self.identity.device_name_for_pub(device_pub)
    }
    fn device_cert_revoked(&self, device_pub: &[u8; 32]) -> bool {
        self.identity.device_cert_revoked(device_pub)
    }
    fn sibling_admissible(&self, device_pub: &[u8; 32], now: u64) -> bool {
        self.identity.store().sibling_admissible(device_pub, now)
    }
    fn owner_pub_for_resources(&self) -> Option<[u8; 32]> {
        self.identity.owner_pub_for_resources()
    }
    fn reinvite_for(&self, device_pub: &[u8; 32]) -> Option<filament_peerloop::refusal::Reinvite> {
        self.identity.reinvite_for(device_pub)
    }
    fn reinvite_refusal(
        &self,
        mut refusal: filament_peerloop::refusal::Refusal,
        device_pub: Option<&[u8; 32]>,
    ) -> filament_peerloop::refusal::Refusal {
        // Same rule as the CLI adapter: only an expiry carries a re-invite, and
        // only when the decision did not already name one.
        if refusal.code == filament_peerloop::refusal::Code::Expired && refusal.reinvite.is_none()
        {
            refusal.reinvite = device_pub.and_then(|d| self.identity.reinvite_for(d));
        }
        refusal
    }
    fn enroll_channel(&self, public_key: &[u8; 32]) -> String {
        self.identity.enroll_channel(public_key)
    }
    fn is_armed(&self) -> bool {
        self.identity.is_armed()
    }
    fn verify_depart(
        &self,
        device_pub: &[u8; 32],
        msg: &str,
        sig: &[u8; 64],
    ) -> std::result::Result<(), &'static str> {
        filament_peerloop::recv::membership::verify_depart(device_pub, msg, sig)
    }
    fn fleet_channel(&self) -> Option<String> {
        #[cfg(feature = "fleet")]
        {
            self.fleet.channel()
        }
        #[cfg(not(feature = "fleet"))]
        {
            None
        }
    }
    fn fleet_rv(&self) -> Option<String> {
        #[cfg(feature = "fleet")]
        {
            self.fleet.rv()
        }
        #[cfg(not(feature = "fleet"))]
        {
            None
        }
    }
    fn is_fleet_channel(&self, ch: &str) -> bool {
        #[cfg(feature = "fleet")]
        {
            self.fleet.is_fleet_channel(ch)
        }
        #[cfg(not(feature = "fleet"))]
        {
            let _ = ch;
            false
        }
    }
    fn make_fleet_hello(&self, cb: &[u8], name: &str) -> anyhow::Result<Value> {
        #[cfg(feature = "fleet")]
        {
            self.fleet.make_hello(cb, name)
        }
        #[cfg(not(feature = "fleet"))]
        {
            let _ = (cb, name);
            anyhow::bail!("fleet is not enabled in this core profile")
        }
    }
    fn fleet_owner_pub(&self) -> Option<[u8; 32]> {
        #[cfg(feature = "fleet")]
        {
            self.fleet.owner_pub()
        }
        #[cfg(not(feature = "fleet"))]
        {
            None
        }
    }
}

/// The exact close frame a reduced Core sends for an open it does not serve.
fn named_close_frame(sid: u64, what: &str) -> Value {
    json!({
        "type": "l2-close",
        "sid": sid,
        "err": format!("{what} is not served by this core profile"),
    })
}

/// The exact control reply a reduced Core daemon sends for an unsupported
/// local request.
fn daemon_refusal_frame(what: &str) -> Value {
    json!({
        "ok": false,
        "err": format!("{what} is not served by this core profile"),
    })
}

async fn refuse_control(conn: &Conn, pid: &str, v: &Value, what: &str) {
    let sid = v["sid"].as_u64().unwrap_or(0);
    conn.log.say(&format!(
        "core: refused {what} from {pid}: this profile does not serve that endpoint"
    ));
    if let Some(t) = conn.transport_of(pid) {
        let _ = t.send_control(&named_close_frame(sid, what)).await;
    }
}

/// Reduced inbound-server profile: every open is an explicit refusal.
pub struct CoreServers;

#[async_trait]
impl RecvServers for CoreServers {
    async fn open_exec(
        &mut self,
        conn: &mut Conn,
        pid: String,
        v: &Value,
        _shell_user: &Option<String>,
        _muxes: &mut HashMap<String, Arc<Mux>>,
        _l2_enabled: bool,
        _parked: &mut Vec<filament_peerloop::recv::dispatch::ParkedOpen>,
    ) -> bool {
        refuse_control(conn, &pid, v, "exec-open").await;
        false
    }
    async fn ssh_sign(
        &mut self,
        conn: &mut Conn,
        pid: &str,
        _t: Arc<dyn Transport>,
        v: &Value,
        _parked: &mut Vec<filament_peerloop::recv::dispatch::ParkedOpen>,
    ) {
        refuse_control(conn, pid, v, "ssh-sign-request").await;
    }
    fn forward_target_allowed(&self, _key: Option<&[u8; 32]>, _host: &str, _port: u16) -> bool {
        false
    }
    async fn exec_control(
        &mut self,
        _pid: &str,
        _v: &Value,
        _muxes: &HashMap<String, Arc<Mux>>,
    ) -> bool {
        false
    }
    async fn apply_reconfigure(
        &mut self,
        _key: &str,
        _dir: &mut PathBuf,
        _shell_user: &mut Option<String>,
        _sess: &mut filament_peerloop::session::Session,
        _sio: &filament_signal::Client,
        _my_uid: &str,
    ) -> bool {
        false
    }
    async fn start_expose(&mut self, _tunnel: Arc<dyn MeshTunnel>) -> usize {
        0
    }
    async fn reconcile_expose(&mut self, _tunnel: &Arc<dyn MeshTunnel>) -> usize {
        0
    }
    async fn reload_expose(&mut self) -> usize {
        0
    }
}

/// Reduced daemon profile: local control requests get an explicit error, not a
/// silent success; warm/mount/proxy/wireguard endpoints are absent.
/// The Core daemon's revocation reads against its device store.
struct CoreRevocationReads(DeviceStore);

impl filament_peerloop::recv::ports::RevocationReads for CoreRevocationReads {
    fn revocation_snapshot(&self) -> Option<(String, String)> {
        // The receive sweep polls this every ~2s. Returning None (the old stub)
        // meant a running Core engine never applied a forget or cut to held
        // links and secrets, so a removal API would have edited files only.
        self.0.revocation_snapshot()
    }
    fn prune_to_store(&self, held: &mut Vec<(String, String)>) -> HashSet<String> {
        self.0.prune_held(held)
    }
    fn key_listed(&self, device_pub: &[u8; 32]) -> bool {
        filament_peerloop::recv::store::RevocationStore::open(self.0.root())
            .device_key_revoked(device_pub, now_secs())
    }
}

pub struct CoreDaemon {
    root: PathBuf,
    store: DeviceStore,
    overlay: OverlayKey,
}

impl CoreDaemon {
    pub fn new(root: PathBuf, store: DeviceStore, overlay: OverlayKey) -> Self {
        Self {
            root,
            store,
            overlay,
        }
    }

    fn reject(req: filament_peerloop::control::Req, what: &str) {
        let reply = daemon_refusal_frame(what);
        tokio::spawn(async move {
            req.reply(&reply).await;
        });
    }
}

#[async_trait]
impl RecvDaemon for CoreDaemon {
    async fn warm_req(
        &mut self,
        conn: &Conn,
        _muxes: &mut HashMap<String, Arc<Mux>>,
        _tx: &mpsc::UnboundedSender<Ev>,
        req: filament_peerloop::control::Req,
    ) {
        // A `Ping` only reads the link this engine already holds, the same
        // answer `tunlion reach` gets from a CLI daemon. Every stream-opening
        // request stays refused.
        if matches!(req.kind, filament_peerloop::control::ReqKind::Ping { .. }) {
            filament_peerloop::daemon_ctl::handle_warm_ping(conn, req).await;
            return;
        }
        Self::reject(req, "warm-link reuse");
    }
    /// The engine's passive snapshot of links whose peer is present now (the
    /// one `tunlion devices` reads for "online"); it probes nothing.
    async fn list_warm(&mut self, req: filament_peerloop::control::Req, conn: &Conn) {
        filament_peerloop::daemon_ctl::handle_list_warm(conn, req, None).await;
    }
    async fn mount(&mut self, req: filament_peerloop::control::Req, _server: &str, _relay: bool) {
        Self::reject(req, "mount");
    }
    async fn unmount(&mut self, req: filament_peerloop::control::Req) {
        Self::reject(req, "unmount");
    }
    async fn list_mounts(&mut self, req: filament_peerloop::control::Req) {
        Self::reject(req, "mount listing");
    }
    async fn mount_health(&mut self, req: filament_peerloop::control::Req) {
        Self::reject(req, "mount health");
    }
    async fn mount_health_tick(&mut self, _host: &dyn HostServices) {}
    async fn warm_bootstrap(
        &mut self,
        _conn: &Conn,
        _tx: &mpsc::UnboundedSender<Ev>,
        req: filament_peerloop::control::Req,
    ) {
        Self::reject(req, "warm bootstrap");
    }
    async fn complete_warm_bootstrap(&mut self, _conn: &Conn, _pid: &str, _reply: &Value) {}
    fn reap_warm_bootstraps(&mut self) {}
    fn revocation_reads(&self) -> Arc<dyn filament_peerloop::recv::ports::RevocationReads> {
        Arc::new(CoreRevocationReads(self.store.clone()))
    }
    fn enroll_channel(&self, public_key: &[u8; 32]) -> String {
        filament_cap::ephemeral::enroll_channel(public_key)
    }
    fn is_armed(&self) -> bool {
        filament_peerloop::recv::store::ArmedStore::open(self.store.root()).is_armed()
    }
    fn verify_depart(
        &self,
        device_pub: &[u8; 32],
        msg: &str,
        sig: &[u8; 64],
    ) -> std::result::Result<(), &'static str> {
        filament_peerloop::recv::membership::verify_depart(device_pub, msg, sig)
    }
    fn fleet_share_root(&self) -> PathBuf {
        self.root.clone()
    }
    fn mark_daemon_ready(&mut self) {}
    fn record_proxy(&self, _bind: &str, _port: u16) {}
    fn maybe_hint_local_wedge(&mut self, _shown: &mut bool) {}
    fn wg_usable(&self) -> bool {
        false
    }
    fn wg_peer_configured(&self, _peer_overlay: &str) -> bool {
        false
    }
    fn wg_withdraw_stale(&self) -> Vec<String> {
        Vec::new()
    }
    fn wg_local_offer(&self) -> anyhow::Result<(String, u16)> {
        anyhow::bail!("wireguard is not served by this core profile")
    }
    async fn wg_adopt_peer(
        &mut self,
        _peer_pub: &str,
        _peer_overlay: &str,
        _our_overlay: &str,
        _mtu: u32,
        _peer_underlay: std::net::IpAddr,
        _peer_wg_port: u16,
        _psk: &filament_transport::direct::wg_psk::WgPsk,
    ) -> anyhow::Result<()> {
        anyhow::bail!("wireguard is not served by this core profile")
    }
    fn subnet_enable(
        &mut self,
        _ifname: &str,
        _prefixes: &[String],
        _snat: bool,
    ) -> anyhow::Result<()> {
        anyhow::bail!("subnet forwarding is not served by this core profile")
    }
    async fn start_overlay_servers(&mut self, _host: &dyn HostServices) -> Vec<String> {
        Vec::new()
    }
    fn daemon_alive(&self) -> Option<u32> {
        // A Core drives an engine only while it holds this root's `up.lock`
        // lease (`Core::prepare_engine`), so this process is the elected one.
        // This relies on every daemon engine this Core builds being given its
        // control slot (`with_control`); keep it so when adding engines.
        Some(std::process::id())
    }
    async fn start_proxy(
        &mut self,
        _server: &str,
        _relay: bool,
    ) -> std::result::Result<(u16, Vec<String>), String> {
        Err("proxy is not served by this core profile".to_string())
    }
    fn sdnotify_ready(&self) {}
    fn sdnotify_status(&self, _status: &str) {}
    fn sdnotify_watchdog(&self) {}
    fn request_reload(&mut self) {}
}

pub struct CorePrompt;

impl RecvPrompt for CorePrompt {
    fn ask_code(&self, _prompt: &str) -> anyhow::Result<Option<String>> {
        Err(anyhow::anyhow!(
            "interactive code entry is not available in this core profile"
        ))
    }
    fn line(&self, _prompt: &str) -> anyhow::Result<String> {
        Err(anyhow::anyhow!(
            "interactive prompts are not available in this core profile"
        ))
    }
    fn echo(&self, _ch: char) {}
    fn enter_raw_mode(&self) -> Option<Box<dyn RawMode>> {
        None
    }
    fn spawn_stdin(
        &self,
        _tx: mpsc::UnboundedSender<Ev>,
        _question_open: Arc<std::sync::atomic::AtomicBool>,
        _present: Arc<dyn filament_peerloop::present::Presentation>,
    ) -> Option<Box<dyn filament_peerloop::recv::ports::StdinOwner>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    fn host() -> CoreHost {
        let dir = tempfile::tempdir().unwrap().keep();
        CoreHost::new(
            dir.clone(),
            DeviceStore::open(&dir),
            CoreSettings::default(),
            OverlayKey::new(dir.join(filament_peerloop::recv::store::OVERLAY_KEY_FILE)),
        )
    }


    /// The host answers the access engine with the same key the device view
    /// reads, and asking never creates one.
    #[test]
    fn the_core_host_signs_and_names_itself_with_the_device_key() {
        let h = host();
        let path = h.config_dir().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE);
        assert_eq!(h.device_pubkey_bytes(), None);
        assert!(h.device_sign_bytes(b"m").is_err());
        assert!(!path.exists(), "asking for the key must not create it");
        let key = OverlayKey::new(&path).public_key_bytes().unwrap();
        assert_eq!(h.device_pubkey_bytes(), Some(key));
        let sig = h.device_sign_bytes(b"msg").unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
            .verify(b"msg", &sig)
            .expect("a signature by the device key");
        assert_eq!(
            existing_device_key(&path).and_then(|k| k.public_key_bytes().ok()),
            Some(key),
            "the device view reads the same key"
        );
    }

    #[test]
    fn relay_setting_maps_only_always_to_relay_only() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        for (raw, want) in [
            ("relay always\n", true),
            ("relay auto\n", false),
            ("relay never\n", false),
            ("", false),
        ] {
            std::fs::write(&config, raw).unwrap();
            let settings = CoreSettings::load(dir.path()).unwrap();
            assert_eq!(settings.relay_only(), want, "{raw:?}");
        }
    }

    #[test]
    fn the_core_daemon_reports_the_real_store_snapshot_and_prunes_held_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        filament_peerloop::recv::store::write_devices_json(&root, r#"[{"name":"a","secret":"s-a"}]"#)
        .unwrap();
        let daemon = CoreDaemon::new(
            root.clone(),
            DeviceStore::open(&root),
            OverlayKey::new(root.join(filament_peerloop::recv::store::OVERLAY_KEY_FILE)),
        );
        assert!(
            daemon.revocation_snapshot().is_some(),
            "a running core must not report an unreadable store"
        );
        let mut held = vec![("a".into(), "s-a".into()), ("b".into(), "s-b".into())];
        assert_eq!(daemon.prune_to_store(&mut held).len(), 1);
        assert_eq!(held, vec![("a".to_string(), "s-a".to_string())]);
    }



    #[test]
    fn core_server_and_daemon_refusals_are_named_frames() {
        for what in ["pty-open", "exec-open", "ssh-sign-request"] {
            let frame = named_close_frame(17, what);
            assert_eq!(frame["type"], "l2-close");
            assert_eq!(frame["sid"], 17);
            assert!(
                frame["err"]
                    .as_str()
                    .is_some_and(|reason| reason.contains(what)),
                "the close must name {what}: {frame}"
            );
        }
        for what in ["warm-link reuse", "mount", "warm bootstrap"] {
            let frame = daemon_refusal_frame(what);
            assert_eq!(frame["ok"], false);
            assert!(
                frame["err"]
                    .as_str()
                    .is_some_and(|reason| reason.contains(what)),
                "the control error must name {what}: {frame}"
            );
        }
    }

}
