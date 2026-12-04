//! The receiving side of a remembered code transfer (`receive --remember`):
//! which key it introduces, and the introduction itself.

use crate::access_gate::Introduced;
use crate::conn::Link;
use crate::recv::ports::RecvStore;
use crate::recv::store::OverlayKey;
use filament_cap::capability::BindingStrength;

/// How long the introduction a remember records lives.
pub const REMEMBER_LIFETIME_SECS: u64 = 24 * 3600;

/// The key a remember may introduce for link `link`: the one it proved with a
/// proof bound to this link (`0x03`), on the binding it has now (`current`,
/// [`crate::conn::proof_fps`]). A proof bound only to this device's key
/// (`0x02`) could have been relayed from another device by the code's peer,
/// and a proof made on another transport says nothing about this one: neither
/// names a key here.
pub fn link_bound_key(link: &Link, current: Option<&(String, String)>) -> Option<[u8; 32]> {
    if link.identity_binding != BindingStrength::Proven {
        return None;
    }
    let (proven, now) = (link.identity_proven_fps.as_ref()?, current?);
    crate::conn::same_fps((&proven.0, &proven.1), (&now.0, &now.1)).then_some(link.identity_device_pub).flatten()
}

/// Remember the ceremony's sender as `name` with `secret`, and record its
/// introduction: a `Pair` for `key` and the default grant (files) under it,
/// for [`REMEMBER_LIFETIME_SECS`], signed with this device's key in
/// `config_dir`. A key already paired here keeps its pairing as it is. With no
/// link-bound key, nothing is stored; a failed introduction removes the record
/// (fail closed: the engine would count nothing for it).
pub fn remember_received(
    store: &dyn RecvStore,
    config_dir: &std::path::Path,
    name: &str,
    secret: &str,
    key: Option<[u8; 32]>,
    now: u64,
) -> anyhow::Result<(String, Introduced)> {
    let Some(key) = key else {
        anyhow::bail!("the sender has not proved its device key on this link");
    };
    let stored = store.devices_store_remembered(name, secret)?;
    let overlay = OverlayKey::new(config_dir.join("overlay.ed25519"));
    match crate::access_gate::introduce_as(
        config_dir,
        &overlay,
        key,
        now + REMEMBER_LIFETIME_SECS,
        &[tunlion_access::Verb::Files],
    ) {
        Ok(done) => Ok((stored, done)),
        Err(e) => {
            let _ = store.devices_remove(&stored);
            anyhow::bail!("could not record the introduction: {e}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_gate::{decide_in, use_ask};
    use crate::access_store::{now_utc_secs, PersistentAccessStore};
    use crate::recv::store::DeviceStore;
    use tunlion_access::Verb;

    fn root(label: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("fil-remember-{label}-{}-{}", std::process::id(), now_utc_secs()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn ask(dir: &std::path::Path, me: &[u8; 32], peer: &[u8; 32], verb: Verb) -> crate::access_gate::Verdict {
        let ps = PersistentAccessStore::open(dir).unwrap();
        decide_in(ps.store(), ps.local_state(), me, peer, &use_ask(verb), now_utc_secs())
    }

    #[test]
    fn a_sender_with_no_link_bound_key_is_not_remembered() {
        let dir = root("nokey");
        let store = DeviceStore::open(&dir);
        let me = OverlayKey::new(dir.join("overlay.ed25519")).public_key_bytes().unwrap();
        let err = remember_received(&store, &dir, "boxa", &"ab".repeat(32), None, now_utc_secs()).unwrap_err();
        assert!(err.to_string().contains("has not proved its device key"), "{err:#}");
        assert!(store.devices_records().is_empty(), "nothing is remembered");
        assert!(!ask(&dir, &me, &[9u8; 32], Verb::Files).allowed);
        assert!(!PersistentAccessStore::has_files(&dir) || PersistentAccessStore::open(&dir).unwrap().store().of_kind(tunlion_objects::Kind::Pair).next().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_proven_sender_is_remembered_with_files_for_a_day() {
        let dir = root("proven");
        let store = DeviceStore::open(&dir);
        let me = OverlayKey::new(dir.join("overlay.ed25519")).public_key_bytes().unwrap();
        let peer = [9u8; 32];
        let now = now_utc_secs();
        let (stored, done) = remember_received(&store, &dir, "boxa", &"ab".repeat(32), Some(peer), now).unwrap();
        assert_eq!(stored, "boxa");
        assert!(matches!(done, Introduced::New(_)));
        let files = ask(&dir, &me, &peer, Verb::Files);
        assert!(files.allowed, "{files:?}");
        assert_eq!(files.until, Some(now + REMEMBER_LIFETIME_SECS));
        assert!(!ask(&dir, &me, &peer, Verb::Shell).allowed, "a remember grants files only");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_introduction_removes_the_record() {
        let dir = root("fail");
        let store = DeviceStore::open(&dir);
        // No device key on disk: the introduction cannot be signed.
        let err = remember_received(&store, &dir, "boxa", &"ab".repeat(32), Some([9u8; 32]), now_utc_secs()).unwrap_err();
        assert!(err.to_string().contains("could not record the introduction"), "{err:#}");
        assert!(store.devices_records().is_empty(), "the record is removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A remember to a key this device already paired keeps that pairing: a
    /// shell grant made under it survives, and nothing narrows it to files.
    #[test]
    fn a_remember_never_narrows_a_live_pairing() {
        let dir = root("keep");
        let store = DeviceStore::open(&dir);
        let key = OverlayKey::new(dir.join("overlay.ed25519"));
        let me = key.public_key_bytes().unwrap();
        let peer = [9u8; 32];
        let now = now_utc_secs();
        let first = crate::access_gate::introduce_as(&dir, &key, peer, now + 7 * 86400, &[Verb::Files, Verb::Shell]).unwrap();
        assert!(matches!(first, Introduced::New(_)));
        let (_, done) = remember_received(&store, &dir, "boxa", &"ab".repeat(32), Some(peer), now).unwrap();
        assert!(matches!(done, Introduced::Kept(h) if Introduced::New(h) == first));
        let shell = ask(&dir, &me, &peer, Verb::Shell);
        assert!(shell.allowed, "the earlier pairing's shell grant survives: {shell:?}");
        assert_eq!(ask(&dir, &me, &peer, Verb::Files).until, Some(now + 7 * 86400), "not shortened to a day");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
