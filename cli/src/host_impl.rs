//! HOST GLUE: the CLI's answers to `filament-peerloop`'s host traits.
//!
//! `filament-peerloop::host` defines [`LogSink`] and [`HostServices`], and
//! `filament-peerloop::present` defines [`Presentation`]; this module implements
//! all three over the CLI's real functions, so a `Conn` built via
//! `Conn::for_command` behaves byte-for-byte as it did when it imported those
//! functions directly. The point of the indirection is that the peer-loop state
//! no longer names the CLI at all, which is what makes its later `git mv` into
//! the crate a move rather than a rewrite.
//!
//! Two helpers whose callers live in frozen modules (`recv_cmd`,
//! `renewal_lifecycle`) could not take a `&dyn` sink without editing those
//! modules, so they are DEFINED here and re-exported from `conn` under their old
//! names. That keeps every call site resolving unchanged.

use std::sync::Arc;
use std::time::Duration;

use filament_cap::capability::{ActionCounts, GateDecision, ShadowCounts};
use filament_peerloop::consent::{PendingRequest, RequestBar};
use filament_peerloop::host::{
    CapGate, DelegatedAccess, HostServices, Level, LiveCut, LiveCutCause, LogSink,
    PersistedPrincipal, StorageFailure, Tone,
};
#[cfg(l3)]
use filament_peerloop::mesh::MeshTunnel;
use filament_peerloop::present::{Ask, Presentation, Progress};
use tokio::sync::{mpsc, oneshot};

/// The terminal `ui` module, as a [`LogSink`].
pub(crate) struct CliLog;

impl LogSink for CliLog {
    fn debug(&self, line: &str) {
        crate::ui::debug(line);
    }
    fn trace(&self, line: &str) {
        crate::ui::trace(line);
    }
    fn say(&self, line: &str) {
        crate::ui::say(line);
    }
    fn say_folded(&self, line: &str) {
        crate::ui::say_folded(line);
    }
    fn critical(&self, line: &str) {
        crate::ui::critical(line);
    }
    fn paint(&self, tone: Tone, s: &str) -> String {
        crate::ui::paint(tone_to_ui(tone), s)
    }
    fn glyph_ok(&self) -> &'static str {
        crate::ui::glyph_ok()
    }
    fn glyph_err(&self) -> &'static str {
        crate::ui::glyph_err()
    }
    fn glyph_arrow(&self) -> &'static str {
        crate::ui::glyph_arrow()
    }
    fn glyph_warn(&self) -> &'static str {
        crate::ui::glyph_warn()
    }
    fn enabled(&self, level: Level) -> bool {
        crate::ui::enabled(level_to_ui(level))
    }
    fn caution(&self, title: &str, body: Option<&str>, actions: &[String]) {
        crate::ui::caution(title, body, actions);
    }
}

fn tone_to_ui(tone: Tone) -> crate::ui::Tone {
    match tone {
        Tone::Brand => crate::ui::Tone::Brand,
        Tone::Accent => crate::ui::Tone::Accent,
        Tone::Ok => crate::ui::Tone::Ok,
        Tone::Err => crate::ui::Tone::Err,
        Tone::Warn => crate::ui::Tone::Warn,
        Tone::Dim => crate::ui::Tone::Dim,
        Tone::Bold => crate::ui::Tone::Bold,
    }
}

/// So `Conn::roster` (which now speaks `Tone`) keeps accepting `ui::Tone` from
/// the frozen command modules (`recv_cmd`, `send_cmd`) unchanged.
impl From<crate::ui::Tone> for Tone {
    fn from(tone: crate::ui::Tone) -> Self {
        match tone {
            crate::ui::Tone::Brand => Tone::Brand,
            crate::ui::Tone::Accent => Tone::Accent,
            crate::ui::Tone::Ok => Tone::Ok,
            crate::ui::Tone::Err => Tone::Err,
            crate::ui::Tone::Warn => Tone::Warn,
            crate::ui::Tone::Dim => Tone::Dim,
            crate::ui::Tone::Bold => Tone::Bold,
        }
    }
}

fn level_to_ui(level: Level) -> crate::ui::Level {
    match level {
        Level::Critical => crate::ui::Level::Critical,
        Level::Info => crate::ui::Level::Info,
        Level::Debug => crate::ui::Level::Debug,
        Level::Trace => crate::ui::Level::Trace,
    }
}

/// The CLI's config/identity/filesystem facts, as [`HostServices`].
pub(crate) struct CliHost;

#[async_trait::async_trait]
impl HostServices for CliHost {
    fn config_dir(&self) -> std::path::PathBuf {
        crate::settings::config_dir()
    }
    fn settings_get_str(&self, key: &str) -> Option<String> {
        crate::settings::get_str(key, None)
    }
    fn settings_get_str_for(&self, key: &str, peer: Option<&str>) -> Option<String> {
        crate::settings::get_str(key, peer)
    }
    fn settings_get_bool(&self, key: &str) -> bool {
        crate::settings::get_bool(key, None)
    }
    fn settings_get_bool_for(&self, key: &str, peer: Option<&str>) -> bool {
        crate::settings::get_bool(key, peer)
    }
    fn create_private_dir(&self, dir: &std::path::Path) -> std::io::Result<()> {
        crate::platform::create_private_dir_all(dir)
    }
    fn publish_received_file(&self, file: &std::fs::File) -> std::io::Result<()> {
        crate::platform::publish_received_file(file)
    }
    fn extract_received_archive(
        &self,
        path: &std::path::Path,
        dir: &std::path::Path,
    ) -> std::result::Result<usize, String> {
        crate::settings::extract_archive(path, dir).map_err(|e| e.to_string())
    }
    fn record_received_file(&self, record: &filament_peerloop::recv::store::ReceivedFileRecord) {
        crate::transfer_history::append(&[crate::transfer_history::Record {
            time: record.time,
            direction: "in",
            peer: record.peer.clone(),
            file: record.file.clone(),
            stored: record.stored.clone(),
            bytes: record.bytes,
            sha256: record.sha256.clone(),
            ok: record.ok,
        }]);
    }
    fn append_receive_log(&self, line: &str) {
        use std::io::Write as _;
        if let Ok(mut f) = crate::platform::open_private_log(&crate::up_log(), false) {
            let _ = writeln!(f, "{line}");
        }
    }
    fn user_key(&self) -> Option<crate::identity::UserKey> {
        crate::identity::UserKey::load(&crate::platform::PlatformKeyStore)
            .ok()
            .flatten()
    }
    fn create_inbox_dir(&self, dir: &std::path::Path) -> std::io::Result<()> {
        crate::platform::create_inbox_dir(dir)
    }
    fn serving_user(&self) -> Option<String> {
        crate::platform::current_username()
    }
    fn free_space(&self, dir: &std::path::Path) -> Option<u64> {
        crate::platform::free_space(dir)
    }
    fn storage_failure(&self, e: &std::io::Error) -> Option<StorageFailure> {
        crate::platform::storage_failure(e)
    }
    fn devices_load(&self) -> Vec<(String, String)> {
        crate::devices_load()
    }
    fn is_self_uid(&self, my_uid: &str, peer_uid: Option<&str>) -> bool {
        crate::is_self_uid(my_uid, peer_uid)
    }
    fn rejoin_unwarned(&self) -> Duration {
        crate::rejoin_unwarned()
    }
    fn relay_banner(&self) -> String {
        crate::relay_banner()
    }
    fn relay_forbidden(&self) -> bool {
        crate::relay_forbidden()
    }
    fn channel_of(&self, secret: &str) -> String {
        crate::channel_of(secret)
    }
    fn roster_snapshot_json(&self) -> Option<String> {
        let owner = crate::load_owner_key()?;
        let now = crate::identity::now_secs();
        let (blob, _changed) = crate::roster::mint_roster(&owner, now).ok()?;
        serde_json::to_string(&blob).ok()
    }
    fn fleet_rv_present(&self) -> bool {
        crate::fleet::rv().is_some()
    }
    fn fleet_grants_snapshot_json(&self, target_pub: &[u8; 32]) -> Option<String> {
        // Owner only, and only for a certified, unrevoked device of THIS owner
        // that has ever been granted something here.
        let owner = crate::load_owner_key()?;
        let store = crate::devices_store::store();
        let rec = store.devices_find_by_device_pub(target_pub)?;
        let cert = crate::identity::DeviceCert::from_json(&rec["deviceCert"])?;
        if cert.user_pub != owner.public_key_bytes()
            || store.device_cert_revoked(target_pub)
            || !store.fleet_grants_ever_for(target_pub)
        {
            return None;
        }
        let now = crate::identity::now_secs();
        let blob = store
            .mint_fleet_grant_set(&owner, target_pub, now, crate::roster::roster_ttl_secs())
            .ok()?;
        serde_json::to_string(&blob).ok()
    }
    fn fleet_grant_applies(&self, device_pub: &[u8; 32], capability: &str) -> bool {
        // The local fleet.owner_grants is read here, at use, every time.
        crate::devices_store::store().fleet_grant_applies(device_pub, capability, crate::identity::now_secs())
    }
    fn cap_ended_at(&self, name: &str, capability: &str) -> Option<u64> {
        crate::device_caps::cap_ended_at(name, capability, crate::identity::now_secs())
    }
    fn grant_ends_passed(&self, now: u64) -> Vec<(String, String, u64)> {
        crate::device_caps::grant_ends_passed(now)
    }
    fn owner_grant_ended_at(&self, device_pub: &[u8; 32], capability: &str) -> Option<u64> {
        crate::devices_store::store().fleet_grant_ended_at(device_pub, capability, crate::identity::now_secs())
    }
    fn fleet_owner_grant_policy(&self) -> filament_cap::fleet_grants::OwnerGrantPolicy {
        crate::devices_store::store().owner_grant_policy()
    }
    #[cfg(l3)]
    fn hostname(&self) -> String {
        crate::l3::hostname()
    }
    fn overlay_identity(&self) -> Result<filament_overlay::Identity, String> {
        crate::overlay::load_identity().map_err(|e| e.to_string())
    }
    fn overlay_pubkey(&self) -> Result<[u8; 32], String> {
        crate::overlay::overlay_pubkey_bytes().map_err(|e| e.to_string())
    }
    fn overlay_sign_possession(&self, msg: &[u8]) -> Result<[u8; 64], String> {
        crate::overlay::overlay_sign_possession(msg).map_err(|e| e.to_string())
    }
    fn device_pubkey_bytes(&self) -> Option<[u8; 32]> {
        crate::overlay::overlay_pubkey_bytes().ok()
    }
    fn device_sign_bytes(&self, msg: &[u8]) -> Result<[u8; 64], String> {
        crate::overlay::load_identity()
            .map(|id| id.sign(msg))
            .map_err(|e| e.to_string())
    }
    #[cfg(l3)]
    fn l3_start(
        &self,
        cidr: &str,
        mtu: u32,
        identity: Option<filament_overlay::Identity>,
        mode: filament_peerloop::mesh::L3Mode,
    ) -> Result<std::sync::Arc<dyn MeshTunnel>, String> {
        // Host facts travel in, rather than the library reading CLI settings:
        // the prefixes to advertise, the signaling addresses to carve out of an
        // exit route, the terminal sink, and the PERSISTED announce sequence.
        // The sequence is opened here, before the receive loop starts, so an
        // announce signed in the loop takes its number from memory.
        let seq = crate::overlay::announce_seq();
        let opts = filament_peerloop::l3::L3Options {
            advertised_prefixes: crate::l3::advertised_prefixes(),
            signaling_addrs: crate::exit_route::signaling_addrs(),
            log: Arc::new(CliLog),
            next_seq: Arc::new(move || seq.next()),
            access: Arc::new(crate::l3::access_inputs),
        };
        let mesh = filament_peerloop::l3::L3::start_with(cidr, mtu, identity, mode, opts)
            .map_err(|e| e.to_string())?;
        Ok(mesh)
    }
    #[cfg(l3)]
    fn l3_state_report(&self, status_json: &str) {
        if let Ok(status) = serde_json::from_str::<filament_peerloop::mesh::L3Status>(status_json) {
            crate::l3_state::write(&status);
        }
    }
    fn ssh_host_pubkeys(&self) -> Vec<String> {
        crate::sshkeys::host_pubkeys()
    }
    fn install_authorized_key(&self, device: &str, pubkey: &str) -> Result<(), String> {
        crate::sshkeys::install_authorized_key(device, pubkey).map_err(|e| e.to_string())
    }
    async fn restore_mounts(&self, server: &str, relay: bool) -> Result<(), String> {
        crate::mount::restore_mounts(server, relay)
            .await
            .map_err(|e| e.to_string())
    }
    fn is_mount_point(&self, local: &str) -> bool {
        crate::mount::is_mount_point(local)
    }
    fn remove_mount(&self, local: &str) -> Result<(), String> {
        crate::mount::remove_mount(local).map_err(|e| e.to_string())
    }
    async fn prepare_mount_transport(
        &self,
        server: &str,
        peer: &str,
        relay: bool,
        port: u16,
    ) -> Result<filament_peerloop::host::MountTransport, String> {
        let info = crate::l2::ensure_peer_bootstrap_port(server, peer, relay, port, false)
            .await
            .map_err(|e| e.to_string())?;
        Ok(filament_peerloop::host::MountTransport {
            login: info.login.clone(),
            host: info.host.clone(),
            rport: info.rport,
            key_path: info.key_path.clone(),
            known_hosts_path: info.known_hosts_path.clone(),
            direct_dest: crate::l2::l3_dest(&info),
        })
    }
    fn write_private_file(&self, path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
        crate::platform::SecretFile::write(path, data)
    }
    fn device_cap_expiry(&self, name: &str, capability: &str) -> Option<u64> {
        let raw = std::fs::read_to_string(self.config_dir().join("devices.json")).ok()?;
        let arr: Vec<serde_json::Value> = serde_json::from_str(&raw).ok()?;
        arr.iter()
            .find(|d| d["name"].as_str() == Some(name))
            .and_then(|d| d["capExpires"][capability].as_u64())
    }
    fn device_known(&self, device_pub: &[u8; 32]) -> bool {
        crate::device_view::devices_find_by_device_pub(device_pub).is_some()
    }
    fn ensure_self_genesis_header(&self, user_key: &crate::identity::UserKey) -> bool {
        crate::ensure_self_genesis_header(&self.config_dir(), user_key)
    }
    fn cap_store(&self) -> Vec<serde_json::Value> {
        // What the gates evaluate: a device grant never outlasts the end on
        // the device's record for the same capability.
        crate::capability::evaluation_cap_store(&self.config_dir())
    }
    fn cap_authoritative(&self) -> bool {
        crate::capability::cap_authoritative()
    }
    fn cap_shadow_counts(&self) -> ShadowCounts {
        crate::capability::cap_shadow_counts()
    }
    fn cap_action_counts(&self) -> Vec<ActionCounts> {
        crate::capability::cap_action_counts()
    }
    fn cert_revoked_for(&self, device_pub: Option<&[u8; 32]>) -> bool {
        crate::identity_state::cert_revoked_for(device_pub)
    }
    fn cert_forgotten_for(&self, device_pub: Option<&[u8; 32]>) -> bool {
        crate::identity_state::cert_forgotten_for(device_pub)
    }
    fn delegated_access_for(&self, device_pub: &[u8; 32]) -> Option<DelegatedAccess> {
        crate::identity_state::delegated_access_for(device_pub).map(|a| DelegatedAccess {
            ceiling: a.ceiling,
            deadline: a.deadline,
        })
    }
    fn device_capability_denied(&self, name: &str, capability: &str) -> bool {
        crate::device_caps::device_capability_denied(name, capability)
    }
    fn device_allows(&self, name: &str, capability: &str) -> bool {
        crate::device_caps::device_allows(name, capability)
    }
    fn device_record_revoked(&self, name: &str) -> bool {
        crate::device_view::device_record_revoked(name)
    }
    fn revoked_record_names(&self, _devices: &[(String, String)]) -> std::collections::HashSet<String> {
        crate::devices_store::store().revoked_record_names()
    }
    fn device_ceiling(&self, name: &str) -> Vec<String> {
        crate::device_caps::device_caps(name).unwrap_or_default()
    }
    fn device_record_grants(&self, name: &str, capability: &str) -> bool {
        crate::device_caps::device_caps(name).is_some_and(|c| c.iter().any(|g| g == capability))
    }
    fn device_key_known(&self, device_pub: &[u8; 32]) -> bool {
        crate::device_view::devices_find_by_device_pub(device_pub).is_some()
    }
    fn gate_settle_ms(&self) -> u64 {
        crate::identity_state::gate_settle_ms()
    }
    fn reinvite_for(&self, device_pub: &[u8; 32]) -> Option<filament_peerloop::refusal::Reinvite> {
        crate::identity_state::reinvite_for(device_pub)
    }
    fn ceiling_covers_action(&self, device_pub: Option<&[u8; 32]>, action: &str) -> bool {
        crate::identity_state::ceiling_covers_action(device_pub, action)
    }
    fn cap_gate_effective(&self, gate: CapGate<'_>) -> GateDecision {
        crate::capability::cap_gate_effective_with_identity(
            gate.legacy_allowed,
            gate.outcome,
            gate.action,
            gate.resource,
            gate.device_pub,
            gate.user_pub,
            gate.binding,
            gate.cert_expires,
            gate.auth_key_caps,
            gate.own_user_pub,
            gate.scoped_in_bounds,
            gate.has_explicit_grant,
            gate.cert_revoked,
            gate.denied,
            gate.ceiling_authorizes,
            gate.identity_state,
        )
    }
    fn now_secs(&self) -> u64 {
        crate::identity::now_secs()
    }
    fn device_cert_for(&self, name: &str) -> Option<filament_id::DeviceCert> {
        crate::device_cert_for(name)
    }
    fn principal_ceiling_for(&self, name: &str) -> Option<Vec<String>> {
        crate::principal_ceiling_for(name)
    }
    fn persisted_principal_for_cert(&self, cert: &filament_id::DeviceCert) -> PersistedPrincipal {
        let (kind, not_after, max_offline, last_seen) = crate::persisted_principal_for_cert(cert);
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
        crate::effective_principal_deadline(cert_expires, not_after, last_seen, max_offline).0
    }
    fn requests_load(&self) -> Vec<PendingRequest> {
        crate::load_requests()
    }
    fn requests_save(&self, requests: &[PendingRequest]) {
        crate::save_requests(requests);
    }
    fn requests_expire(&self, requests: &mut Vec<PendingRequest>) {
        crate::expire_requests(requests);
    }
    fn request_bar(&self, peer: &str) -> Option<RequestBar> {
        crate::request_bar(peer)
    }
    fn enqueue_request_if_requestable(&self, peer: &str, capability: &str) {
        // The CLI keeps its unverified/empty-name filter, capability filter,
        // bar check, TTL, dedup, eviction, persistence and notify hook. The
        // library only names the moment a refused open becomes a request.
        crate::enqueue_if_requestable(peer, capability);
    }
    fn device_set_cap(
        &self,
        name: &str,
        capability: &str,
        grant: bool,
        expires: Option<u64>,
    ) -> Result<(), String> {
        crate::device_set_cap(name, capability, grant, expires).map_err(|e| e.to_string())
    }
    fn existing_cap_end(&self, name: &str, capability: &str) -> Option<Option<u64>> {
        crate::device_caps::existing_cap_end(name, capability, crate::identity::now_secs())
    }
    fn issue_signed_bounded_grant(
        &self,
        device: &str,
        capability: &str,
        expires: u64,
    ) -> Result<bool, String> {
        crate::issue_signed_bounded_grant(device, capability, expires).map_err(|e| e.to_string())
    }
    fn control_sock_path(&self) -> Option<std::path::PathBuf> {
        crate::platform::control_sock_path_if_served()
    }
    async fn serve_control(
        &self,
        tx: mpsc::UnboundedSender<filament_peerloop::control::Req>,
        ready: Option<oneshot::Sender<()>>,
    ) -> Result<(), String> {
        crate::platform::serve_control(tx, ready)
            .await
            .map_err(|e| e.to_string())
    }
    #[cfg(feature = "forward-server")]
    async fn connect_local_stream(
        &self,
        host: &str,
        port: u16,
    ) -> std::io::Result<tokio::net::TcpStream> {
        // The same dial the acceptor always ran. The loopback rule and the
        // per-device allowlist were applied by the caller before this point.
        // Gated: a reduced build has no local-dial implementation, so the
        // host trait's inert refusal applies instead.
        tokio::net::TcpStream::connect((host, port)).await
    }
    fn live_session_cut(&self, idev: Option<&[u8; 32]>) -> Option<LiveCut> {
        let cut = crate::identity_state::live_session_cut(idev)?;
        let (cause, expires_at) = match cut {
            crate::identity_state::LiveCut::Revoked => (LiveCutCause::Revoked, None),
            crate::identity_state::LiveCut::Expired(at) => (LiveCutCause::Expired, Some(at)),
            crate::identity_state::LiveCut::Forgotten => (LiveCutCause::Forgotten, None),
        };
        Some(LiveCut {
            cause,
            expires_at,
            reason: cut.reason_for(idev),
        })
    }
    fn live_capability_cut(&self, idev: Option<&[u8; 32]>, action: &str) -> Option<String> {
        use filament_peerloop::refusal;
        let idev = idev?;
        // Forget and certificate revocation keep the SAME order and wording as
        // `live_session_cut`, which every serving loop asks first. Duplicating
        // them here is deliberate: a caller that asks only this predicate must
        // still report the decision a person made before any capability
        // question, never "shell revoked" for a device that was forgotten.
        if crate::identity_state::cert_forgotten_for(Some(idev)) {
            return Some(refusal::UNRECOGNIZED_REASON.to_string());
        }
        if crate::identity_state::cert_revoked_for(Some(idev)) {
            return Some(crate::identity_state::DEVICE_REVOKED_REASON.to_string());
        }
        // The deny list, the local grants and the enrolment ceiling are keyed
        // by the name on the record the verified KEY resolved to. A key with no
        // record is the forget case above; not being known here is no opinion,
        // not a cut.
        let record = crate::device_view::devices_find_by_device_pub(idev)?;
        let name = record["name"].as_str()?;

        // #244: a revoke is a DECISION (`deniedCaps`), not merely the absence
        // of a grant, and it outranks every grant source and the daemon's
        // blanket shell policy. This is the cut an established ssh/L2 stream
        // must take when `tunlion revoke <device> shell` lands.
        if crate::device_caps::device_capability_denied(name, action) {
            return Some(refusal::revoked_reason(Some(name)));
        }

        // A delegated record's owner-signed enrolment ceiling is authoritative:
        // once it stops covering the action, no grant here can widen it back.
        // Asked separately from `device_allows`, which reads the record's grant
        // list: the ceiling is its own source, exactly as the shell gate asks it.
        if crate::principal_ceiling_for(name).is_some_and(|ceiling| {
            !ceiling.iter().any(|c| c.eq_ignore_ascii_case(action))
        }) {
            return Some(refusal::CEILING_REASON.to_string());
        }

        // A bounded local grant that has LAPSED is a withdrawal with a
        // timestamp: the cap list no longer holds it, while `capExpires` still
        // records the end the owner set. Absence alone is NOT a cut here: this
        // store-level host cannot see whether the daemon admitted the stream
        // under the blanket `--shell` / `--shell-only` / `TUNLION_L2` policy,
        // and cutting every ungranted stream in those documented modes would
        // break them. A withdrawn owner/fleet grant has the same shape (the
        // held set is REPLACED, not tombstoned), so a still-held grant is
        // consulted as a protector but its absence is not proof of loss.
        // The deny above is the revocation decision this predicate exists for;
        // this branch covers a grant that ran out.
        let now = crate::identity::now_secs();
        let lapsed = self
            .device_cap_expiry(name, action)
            .is_some_and(|at| !crate::capability::grant_active(at, now));
        if lapsed {
            // The same owner-signed sources the open gate reads must protect a
            // still-live grant: a held fleet set on a joined device, and an
            // owner-signed grant in this machine's cap store (a bounded approval
            // writes both, and a separate user-wide grant can outlive it).
            let user_pub: Option<[u8; 32]> = record["deviceCert"]["userPub"]
                .as_str()
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| b.try_into().ok());
            let signed_grant = crate::capability::cap_fleet_inputs(
                &crate::settings::config_dir(),
                "self",
                action,
                Some(idev),
                user_pub.as_ref(),
                None,
            )
            .1;
            if !crate::device_caps::device_allows(name, action)
                && !crate::devices_store::store().fleet_grant_applies(idev, action, now)
                && !signed_grant
                && !crate::identity_state::ceiling_covers_action(Some(idev), action)
            {
                return Some(refusal::not_granted_reason(Some(name)));
            }
        }
        None
    }
    fn peer_liveness_alive(&self, idev: Option<&[u8; 32]>) -> Option<bool> {
        crate::identity_state::peer_liveness_alive(idev)
    }
    fn revoke_recheck_interval(&self) -> Duration {
        crate::revoke_recheck_interval()
    }
    fn signaling_snapshot(&self) -> serde_json::Value {
        crate::signaling_health::snapshot_json()
    }
    fn report_signaling(&self, health: &crate::signaling_health::Health) {
        crate::signaling_health::report(health)
    }
    fn launch_report(
        &self,
        server: &str,
        dir: &std::path::Path,
        relay: bool,
        shell_user: Option<&str>,
        no_proxy_fallback: bool,
    ) -> serde_json::Value {
        crate::up_logs::launch_report(server, dir, relay, shell_user, no_proxy_fallback)
    }
}

/// A fresh [`LogSink`] over the real terminal UI.
pub(crate) fn cli_log() -> Arc<dyn LogSink> {
    Arc::new(CliLog)
}

/// The terminal `ui` module, as a [`Presentation`]. Every method is a one-line
/// pass-through on purpose: the receive loop's bytes at a tty stay identical to
/// the imports it used to make.
pub(crate) struct CliScreen;

impl Presentation for CliScreen {
    fn clear_sticky(&self) {
        crate::ui::clear_sticky();
    }
    fn sticky_ask(&self, question: &str) -> Ask {
        crate::ui::sticky_ask(question);
        Ask::Fronted
    }
    fn progress(&self, label: &str, total: u64) -> Box<dyn Progress> {
        Box::new(CliBar(crate::ui::Progress::new(label, total)))
    }
    fn clipboard(&self, text: &str) {
        // The return value only tells an interactive caller whether the OS
        // clipboard looks reachable; the receive loop has never needed it.
        let _ = crate::ui::clipboard(text);
    }
    fn answer_echo(&self, ch: char) {
        crate::ui::answer_echo(ch);
    }
}

/// The CLI's real transfer bar, behind the host-free [`Progress`] handle.
struct CliBar(crate::ui::Progress);

impl Progress for CliBar {
    fn tick(&mut self, bytes: u64) {
        self.0.tick(bytes);
    }
    fn done(&self, bytes: u64) {
        self.0.done(bytes);
    }
}

/// A fresh [`Presentation`] over the real terminal.
pub(crate) fn cli_screen() -> Arc<dyn Presentation> {
    Arc::new(CliScreen)
}

/// A fresh [`HostServices`] over the real CLI.
pub(crate) fn cli_host() -> Arc<dyn HostServices> {
    Arc::new(CliHost)
}

/// A peer's message needs a reply, but its link has no transport attached, so
/// it is dropped. Say so. The sender cannot tell a dropped message from a slow
/// one and waits out its own deadline: that is how the join hang looked from
/// the joiner's side, and one line here would have named it on the owner's.
/// Since the transports announce a link before reading it (net.rs
/// `announce_then_read`, direct.rs `UnreadTransport`), this is reachable only
/// for a link that went away between the frame being queued and handled.
///
/// Defined here (re-exported from `conn`) because its callers include frozen
/// modules; it renders through `ui` directly, which is exactly the host's job.
pub(crate) fn dropped_no_transport(pid: &str, what: &str) {
    // The sentence moved with the mount admission; the sink is the one thing
    // the library must not name itself.
    filament_peerloop::conn::dropped_no_transport(&CliLog, pid, what);
}

/// The owner public key that names this machine's resources.
///
/// Prefers the local user key (an owner device holds one), and falls back to the
/// `user_pub` inside this device's own certificate (a joined device does not).
/// Both are the SAME key: a device certificate is signed by the owner, and
/// carries the owner's public half. Using only the first is a bug that silently
/// disables capability resources on every fleet member.
///
/// Defined here (re-exported from `conn`) because its callers include frozen
/// modules; it reads the keystore and the config dir, which is host business.
pub(crate) fn owner_pub_for_resources() -> Option<[u8; 32]> {
    let local_pub = crate::overlay::overlay_pubkey_bytes().ok();
    crate::devices_store::store().owner_pub_for_resources(local_pub.as_ref())
}
