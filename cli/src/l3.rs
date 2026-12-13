//! CLI shim for the L3 overlay data plane.
//!
//! The implementation moved, whole, to `filament-peerloop::l3`: the same TUN and
//! userspace-netstack paths, routes, exit-route plan and device-name responder the
//! daemon used before. This module only supplies the two facts that are still
//! the CLI's own — the `advertise-routes` setting and this machine's short name —
//! and re-exports the library API (`L3::start`, `dial`, `bind`, `addr_of`,
//! `is_verified_peer`, …). No implementation is duplicated here.

pub use filament_peerloop::l3::*;

/// This mesh's names for its devices (`<device>.<name>`): the mesh label,
/// from the mesh root and the same on every member, then the owner's
/// optional local mesh name (`set mesh-name`). Empty before setup or a join.
pub(crate) fn mesh_names() -> Vec<String> {
    use filament_peerloop::access_store::{PersistentAccessStore, current_mesh_name};
    // Inside a listing, read the store that listing already opened (#1143).
    let names = |ps: &PersistentAccessStore| -> Vec<String> {
        let label = filament_peerloop::l3::mesh_label_of(ps.store());
        let alias = current_mesh_name(ps.store(), crate::identity::now_secs()).filter(|a| Some(a) != label.as_ref());
        label.into_iter().chain(alias).collect()
    };
    if let Some(listed) = crate::listing_snapshot::with_active_access(names) {
        return listed.unwrap_or_default();
    }
    filament_peerloop::access_store::mesh_names_in(
        &crate::platform::Paths::config_dir(),
        crate::identity::now_secs(),
    )
}

/// The name devices are shown under: the local mesh name when the owner set one, else
/// the mesh label.
pub(crate) fn mesh_name() -> Option<String> {
    mesh_names().pop()
}

/// The owner's local mesh name alone (`set mesh-name`), if set.
pub(crate) fn local_mesh_name() -> Option<String> {
    use filament_peerloop::access_store::{PersistentAccessStore, current_mesh_name};
    let dir = crate::platform::Paths::config_dir();
    PersistentAccessStore::exists(&dir).then_some(())?;
    current_mesh_name(PersistentAccessStore::open(&dir).ok()?.store(), crate::identity::now_secs())
}

/// `host` without one of this mesh's suffixes (`dvps.lion` -> `dvps`). Pure.
pub(crate) fn strip_mesh_suffix<'a>(host: &'a str, meshes: &[String]) -> &'a str {
    meshes
        .iter()
        .find_map(|m| host.strip_suffix(m.as_str())?.strip_suffix('.'))
        .filter(|l| !l.is_empty())
        .unwrap_or(host)
}

/// How native tools spell a device here (shared with the Core library).
pub(crate) use filament_peerloop::dns::device_host;

/// The prefixes this machine offers to carry, read from the CLI's setting.
pub fn advertised_prefixes() -> Vec<String> {
    filament_peerloop::mesh::advertised_prefixes(
        crate::settings::get_str("advertise-routes", None).as_deref(),
    )
}

pub(crate) fn access_inputs_for(
    cache: &filament_peerloop::access_store::SharedAccessStore,
    config_dir: &std::path::Path,
    self_key: Option<[u8; 32]>,
    has_local_user_key: bool,
    now_utc: u64,
) -> HostAccess {
    // The same presence test the daemon gates use: any access file at all
    // means a store, and a store that cannot be read fails closed below.
    if filament_peerloop::access_store::PersistentAccessStore::has_files(config_dir) {
        return match cache.with_store(config_dir, |ps| {
            let mut local = ps.local_state().clone();
            // `tunlion set explicit-only on|off` writes the settings file,
            // and setup only seeded the store from it when none was stored,
            // so a set made after setup would never reach the gate. An
            // explicit on/off in settings wins over the stored value here;
            // unset/auto keeps the store's (the setup-time default).
            match crate::settings::get_str_at(config_dir, "explicit-only", None).as_deref() {
                Some("on") => local.explicit_only = Some(true),
                Some("off") => local.explicit_only = Some(false),
                _ => {}
            }
            if local.explicit_only.is_none() && has_local_user_key {
                local.explicit_only = Some(true);
            }
            let rev = ps.revision();
            let cuts_privs = if !cache.cuts_fresh_for(rev, now_utc, 30) {
                let cuts: std::collections::BTreeSet<[u8; 32]> =
                    filament_peerloop::access_store::all_cut_devices(
                        ps.store(),
                        self_key.as_ref(),
                        &local,
                        now_utc,
                    )
                    .into_iter()
                    .collect();
                let privs = filament_peerloop::access_store::privileged_signers(
                    ps.store(),
                    self_key.as_ref(),
                    &local,
                    now_utc,
                );
                let held = filament_peerloop::access_store::held_hashes_from_store(ps.store());
                Some((cuts, privs, held, rev))
            } else {
                None
            };
            let store = ps.store_arc();
            Ok((
                cuts_privs,
                HostAccess {
                    self_key,
                    store: Some(store),
                    local,
                    now_utc,
                },
            ))
        }) {
            Ok((cuts_privs, host)) => {
                if let Some((cuts, privs, held, rev)) = cuts_privs {
                    cache.set_snapshots_for_rev(
                        filament_peerloop::access_store::CutSnapshot::Active(cuts),
                        privs,
                        held,
                        rev,
                        now_utc,
                    );
                }
                host
            }
            Err(_) => {
                cache.set_cut_snapshot(filament_peerloop::access_store::CutSnapshot::FailClosed);
                HostAccess {
                    self_key,
                    // Fail closed when a persisted access store is corrupt.
                    store: Some(std::sync::Arc::new(tunlion_objects::Store::new([0u8; 32]))),
                    now_utc,
                    ..HostAccess::default()
                }
            }
        };
    }
    // No access store: the gate holds no objects and drops what needs a
    // decision. Nothing is derived from older local state.
    cache.set_cut_snapshot(filament_peerloop::access_store::CutSnapshot::Inactive);
    HostAccess { self_key, now_utc, ..HostAccess::default() }
}

/// The inbound gate's inputs from this host: its verified access store, its
/// device key and the time. Read every few seconds by the daemon, so a change
/// applies without a restart.
pub fn access_inputs() -> HostAccess {
    static ACCESS_CACHE: std::sync::OnceLock<filament_peerloop::access_store::SharedAccessStore> =
        std::sync::OnceLock::new();
    let cache = ACCESS_CACHE.get_or_init(filament_peerloop::access_store::SharedAccessStore::new);
    let config_dir = crate::platform::Paths::config_dir();
    let has_local_user_key = matches!(
        crate::identity::UserKey::load(&crate::platform::PlatformKeyStore),
        Ok(Some(_))
    );
    let self_key = crate::overlay::overlay_pubkey_bytes().ok();
    let now_utc = crate::identity::now_secs();
    access_inputs_for(cache, &config_dir, self_key, has_local_user_key, now_utc)
}

/// This machine's short hostname (MagicDNS, the `init` name suggestion, the
/// forward-to-self check). Asks the OS through the CLI's platform adapter.
pub fn hostname() -> String {
    filament_peerloop::mesh::short_host_label(&crate::platform::os_hostname().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::access_inputs_for;
    use filament_peerloop::access_store::{PersistentAccessStore, SharedAccessStore};
    use filament_peerloop::l3::gate::Gate;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::net::IpAddr;
    use std::path::PathBuf;
    use tunlion_objects::{owner_fingerprint, CredKind, Credential, Object, Signed};

    fn tcp_v4(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x02;
        pkt
    }
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let mut b = [0u8; 8];
            getrandom::getrandom(&mut b).unwrap();
            let p = std::env::temp_dir().join(format!("tunlion-cli-l3-{label}-{}", u64::from_le_bytes(b)));
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn gen_dev() -> [u8; 32] {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        kp.public_key().as_ref().try_into().unwrap()
    }

    fn ip(a: [u8; 4]) -> IpAddr {
        IpAddr::V4(a.into())
    }

    #[test]
    fn access_inputs_corrupt_and_missing_self_key_fail_closed_and_user_key_defaults_explicit_only() {
        let dir = TempDir::new("inputs");
        let cache = SharedAccessStore::new();
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let root = owner_fingerprint(&pk);
        let me = gen_dev();
        let mem = gen_dev();
        let me_ip = [100, 64, 0, 1];
        let mem_ip = [100, 64, 0, 2];

        {
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            let sign = |obj: Object| Signed::sign(obj, pk.clone(), |m| sk.sign(m).to_vec());
            ps.insert_signed(&sign(Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "p".into(), held_on: None },
            }))
            .unwrap();
            ps.insert_signed(&sign(Object::Mesh { window: 86_400, until: None }))
                .unwrap();
            ps.insert_signed(&sign(Object::Enrol { device: me, until: None })).unwrap();
            ps.insert_signed(&sign(Object::Enrol { device: mem, until: None })).unwrap();
            ps.record_heard(2000).unwrap();
            // Store files without the active marker are still a store: the
            // gate reads them (it never falls back to another source).
            assert!(!PersistentAccessStore::exists(&dir.0));
            assert!(PersistentAccessStore::has_files(&dir.0));
            ps.mark_setup_complete_and_activate(&me).unwrap();
            assert!(PersistentAccessStore::exists(&dir.0));
        }

        // With a local user key, explicit_only defaults to Some(true), blocking unlisted ports.
        let host_owner = access_inputs_for(&cache, &dir.0, Some(me), true, 2500);
        assert_eq!(host_owner.local.explicit_only, Some(true));
        let g = Gate::new(vec![ip(me_ip)]);
        g.refresh(host_owner, (vec![ip(me_ip)], vec![]), &[ip(me_ip)]);
        g.peer_up("mem", "member", vec![ip(mem_ip)], Some(mem));
        assert!(!g.inbound("mem", &tcp_v4(mem_ip, 40000, me_ip, 22)));

        // `set explicit-only off` writes only the settings file; it must win
        // over the stored default here, or the set is a silent no-op. (The
        // gate's LAN-rule allow for explicit_only=false is covered in
        // filament-peerloop's gate tests; this asserts the overlay.)
        std::fs::write(dir.0.join("config"), "explicit-only off\n").unwrap();
        let host_off = access_inputs_for(&cache, &dir.0, Some(me), true, 2500);
        assert_eq!(host_off.local.explicit_only, Some(false));

        // And `set explicit-only on` wins back the same way.
        std::fs::write(dir.0.join("config"), "explicit-only on\n").unwrap();
        let host_on = access_inputs_for(&cache, &dir.0, Some(me), true, 2500);
        assert_eq!(host_on.local.explicit_only, Some(true));

        // When a store is present without self_key, the gate fails closed.
        let host_nokey = access_inputs_for(&cache, &dir.0, None, false, 2500);
        g.refresh(host_nokey, (vec![ip(me_ip)], vec![]), &[ip(me_ip)]);
        assert!(!g.inbound("mem", &tcp_v4(mem_ip, 40000, me_ip, 22)));

        // Corrupt local.json -> access_inputs returns fail-closed empty store.
        std::fs::write(dir.0.join("access").join("local.json"), "{corrupt").unwrap();
        cache.invalidate();
        let host_corrupt = access_inputs_for(&cache, &dir.0, Some(me), false, 2500);
        assert!(host_corrupt.store.as_ref().unwrap().is_empty());
        g.refresh(host_corrupt, (vec![ip(me_ip)], vec![]), &[ip(me_ip)]);
        assert!(!g.inbound("mem", &tcp_v4(mem_ip, 40000, me_ip, 22)));
    }
}
