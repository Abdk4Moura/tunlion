//! CLI shim for the L3 overlay data plane.
//!
//! The implementation moved, whole, to `filament-peerloop::l3`: the same TUN and
//! userspace-netstack paths, routes, exit-route plan and MagicDNS machinery the
//! daemon used before. This module only supplies the two facts that are still
//! the CLI's own — the `advertise-routes` setting and this machine's short name —
//! and re-exports the library API (`L3::start`, `dial`, `bind`, `addr_of`,
//! `is_verified_peer`, …). No implementation is duplicated here.

pub use filament_peerloop::l3::*;

/// The prefixes this machine offers to carry, read from the CLI's setting.
pub fn advertised_prefixes() -> Vec<String> {
    filament_peerloop::mesh::advertised_prefixes(
        crate::settings::get_str("advertise-routes", None).as_deref(),
    )
}

/// The inbound gate's inputs from this host: its fleet role, the
/// `explicit-only` setting, the exposed ports and the advertised prefixes.
/// Read every few seconds by the daemon, so a change applies without a restart.
pub fn access_inputs() -> HostAccess {
    let config_dir = crate::platform::Paths::config_dir();
    if filament_peerloop::access_store::PersistentAccessStore::exists(&config_dir) {
        let self_key = crate::overlay::overlay_pubkey_bytes().ok();
        let now_utc = crate::identity::now_secs();
        return match filament_peerloop::access_store::PersistentAccessStore::open(&config_dir) {
            Ok(ps) => HostAccess {
                self_key,
                store: Some(std::sync::Arc::new(ps.store().clone())),
                local: ps.local_state().clone(),
                now_utc,
                ..HostAccess::default()
            },
            Err(_) => HostAccess {
                self_key,
                // Fail closed when a persisted access store is corrupt.
                store: Some(std::sync::Arc::new(tunlion_objects::Store::new([0u8; 32]))),
                now_utc,
                ..HostAccess::default()
            },
        };
    }
    let owner_device = matches!(
        crate::identity::UserKey::load(&crate::platform::PlatformKeyStore),
        Ok(Some(_))
    );
    let in_fleet = owner_device || crate::identity_flow::local_device_cert().is_some();
    let explicit_only = match crate::settings::get_str("explicit-only", None).as_deref() {
        Some("on") => Some(true),
        Some("off") => Some(false),
        _ => None,
    };
    HostAccess {
        in_fleet,
        owner_device,
        explicit_only,
        exposed: crate::expose::load().into_iter().map(|b| (b.port, b.peers)).collect(),
        advertised: advertised_prefixes(),
        ..HostAccess::default()
    }
}

/// This machine's short hostname (MagicDNS, the `init` name suggestion, the
/// forward-to-self check). Asks the OS through the CLI's platform adapter.
pub fn hostname() -> String {
    filament_peerloop::mesh::short_host_label(&crate::platform::os_hostname().unwrap_or_default())
}
