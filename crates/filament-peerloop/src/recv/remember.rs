//! The receiving side of a remembered code transfer (`receive --remember`):
//! which key it introduces, and the introduction itself.

use crate::access_gate::Introduced;
use crate::conn::Link;
use crate::recv::ports::RecvStore;
use crate::recv::store::OverlayKey;
use filament_cap::capability::BindingStrength;
use filament_id::DeviceCert;

/// How long the introduction a remember records lives.
pub const REMEMBER_LIFETIME_SECS: u64 = 24 * 3600;

/// The key a remember may introduce for link `link`: a remembered key must be
/// proven on this link, with a proof bound to it (`0x03`), on the binding it
/// has now (`current`, [`crate::conn::proof_fps`]). A proof not bound to this
/// link names no key here.
pub fn link_bound_key(link: &Link, current: Option<&(String, String)>) -> Option<[u8; 32]> {
    if link.identity_binding != BindingStrength::Proven {
        return None;
    }
    let (proven, now) = (link.identity_proven_fps.as_ref()?, current?);
    crate::conn::same_fps((&proven.0, &proven.1), (&now.0, &now.1)).then_some(link.identity_device_pub).flatten()
}

/// The certificate a remember records for link `link`: the one whose key
/// [`link_bound_key`] names (proven on this link, on the binding it has now),
/// from the proof's own record (`proven`, the provisional identity the proof
/// wrote), and only while it verifies. None for anything else.
pub fn link_bound_cert(
    link: &Link,
    current: Option<&(String, String)>,
    proven: Option<DeviceCert>,
    now: u64,
) -> Option<DeviceCert> {
    let key = link_bound_key(link, current)?;
    proven.filter(|c| c.device_pub == key && c.verify(now).is_ok())
}

/// Remember the ceremony's sender as `name` with `secret`, and record its
/// introduction: the record holds the certificate the ceremony proved (so a
/// later link named by it is keyed by the record, and a proof of another key
/// on it is refused), and the access store a `Pair` for its key and the
/// default grant (files) under it, for [`REMEMBER_LIFETIME_SECS`], signed with
/// this device's key in `config_dir`. A key already paired here keeps its
/// pairing as it is. With no link-bound certificate, nothing is stored; a
/// failure after the record was stored removes it (fail closed).
pub fn remember_received(
    store: &dyn RecvStore,
    config_dir: &std::path::Path,
    name: &str,
    secret: &str,
    cert: Option<&DeviceCert>,
    now: u64,
) -> anyhow::Result<(String, Introduced)> {
    let Some(cert) = cert else {
        anyhow::bail!("the sender has not proved its device key on this link");
    };
    let key = cert.device_pub;
    let stored = store.devices_store_remembered(name, secret)?;
    if let Err(e) = store.devices_set_remembered_cert(&stored, secret, cert) {
        let _ = store.devices_remove(&stored);
        anyhow::bail!("could not record the device key: {e}");
    }
    let overlay = OverlayKey::in_dir(config_dir);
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

    /// A sender's device certificate (a self-certificate, as an ownerless
    /// device or a browser proves).
    fn sender(seed: u8) -> DeviceCert {
        let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        DeviceCert::self_certify(&kp, now_utc_secs(), 3600).unwrap()
    }

    fn ask(dir: &std::path::Path, me: &[u8; 32], peer: &[u8; 32], verb: Verb) -> crate::access_gate::Verdict {
        let ps = PersistentAccessStore::open(dir).unwrap();
        decide_in(ps.store(), ps.local_state(), me, peer, &use_ask(verb), now_utc_secs())
    }

    #[test]
    fn a_sender_with_no_link_bound_key_is_not_remembered() {
        let dir = root("nokey");
        let store = DeviceStore::open(&dir);
        let me = OverlayKey::new(dir.join(crate::recv::store::OVERLAY_KEY_FILE)).public_key_bytes().unwrap();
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
        let me = OverlayKey::new(dir.join(crate::recv::store::OVERLAY_KEY_FILE)).public_key_bytes().unwrap();
        let cert = sender(9);
        let peer = cert.device_pub;
        let now = now_utc_secs();
        let (stored, done) = remember_received(&store, &dir, "boxa", &"ab".repeat(32), Some(&cert), now).unwrap();
        assert_eq!(stored, "boxa");
        assert_eq!(store.device_cert_for("boxa").map(|c| c.device_pub), Some(peer), "the record holds the proven key");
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
        let err = remember_received(&store, &dir, "boxa", &"ab".repeat(32), Some(&sender(9)), now_utc_secs()).unwrap_err();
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
        let key = OverlayKey::new(dir.join(crate::recv::store::OVERLAY_KEY_FILE));
        let me = key.public_key_bytes().unwrap();
        let cert = sender(9);
        let peer = cert.device_pub;
        let now = now_utc_secs();
        let first = crate::access_gate::introduce_as(&dir, &key, peer, now + 7 * 86400, &[Verb::Files, Verb::Shell]).unwrap();
        assert!(matches!(first, Introduced::New(_)));
        let (_, done) = remember_received(&store, &dir, "boxa", &"ab".repeat(32), Some(&cert), now).unwrap();
        assert!(matches!(done, Introduced::Kept(h) if Introduced::New(h) == first));
        let shell = ask(&dir, &me, &peer, Verb::Shell);
        assert!(shell.allowed, "the earlier pairing's shell grant survives: {shell:?}");
        assert_eq!(ask(&dir, &me, &peer, Verb::Files).until, Some(now + 7 * 86400), "not shortened to a day");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The link the remember's proof was made on, Proven as `key` on the
    /// binding `LINK`.
    fn proven_link(key: [u8; 32]) -> Link {
        let host: std::sync::Arc<dyn crate::host::HostServices> = std::sync::Arc::new(crate::host::NoHost);
        let mut l = crate::shell_gate::link_fixture::link(host, Some(key), None);
        l.identity_binding = BindingStrength::Proven;
        l.identity_proven_fps = Some((LINK.0.into(), LINK.1.into()));
        l
    }

    const LINK: (&str, &str) = ("SHA-256 AA:01", "SHA-256 BB:02");

    fn fps(f: (&str, &str)) -> Option<(String, String)> {
        Some((f.0.into(), f.1.into()))
    }

    /// The receiver's capture point: the certificate a remember records is the
    /// one the proof on THIS link proved, on the binding the link has now, and
    /// only while it verifies.
    #[test]
    fn a_remember_records_only_the_certificate_proven_on_this_link() {
        let now = now_utc_secs();
        let cert = sender(9);
        let l = proven_link(cert.device_pub);
        // Allowed: proven here, on this binding (either order), still valid.
        assert_eq!(
            link_bound_cert(&l, fps((LINK.1, LINK.0)).as_ref(), Some(cert.clone()), now).map(|c| c.device_pub),
            Some(cert.device_pub),
        );
        // Another key's provisional certificate: not the key proven here.
        assert!(link_bound_cert(&l, fps(LINK).as_ref(), Some(sender(10)), now).is_none(), "another key");
        // The link's fingerprints are no longer the proven ones.
        assert!(
            link_bound_cert(&l, fps((LINK.0, "SHA-256 CC:03")).as_ref(), Some(cert.clone()), now).is_none(),
            "a rebuilt transport"
        );
        assert!(link_bound_cert(&l, None, Some(cert.clone()), now).is_none(), "fingerprints unknown");
        // An expired certificate, for the very key proven here.
        let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
        let expired = DeviceCert::self_certify(&kp, now - 7200, 3600).unwrap();
        assert_eq!(expired.device_pub, cert.device_pub);
        assert!(link_bound_cert(&l, fps(LINK).as_ref(), Some(expired), now).is_none(), "expired");
        // Not Proven, or no proof recorded: nothing.
        let mut inferred = proven_link(cert.device_pub);
        inferred.identity_binding = BindingStrength::Inferred;
        assert!(link_bound_cert(&inferred, fps(LINK).as_ref(), Some(cert.clone()), now).is_none(), "inferred");
        assert!(link_bound_cert(&l, fps(LINK).as_ref(), None, now).is_none(), "no provisional record");
    }

    /// A remember never re-keys a device: the ceremony's record takes only
    /// the key that ceremony proved, and a record already holding another key
    /// (or another ceremony's record) is refused, with nothing introduced.
    #[test]
    fn a_remember_records_only_the_ceremony_s_key() {
        let dir = root("rekey");
        let store = DeviceStore::open(&dir);
        let me = OverlayKey::new(dir.join(crate::recv::store::OVERLAY_KEY_FILE)).public_key_bytes().unwrap();
        let (first, other) = (sender(9), sender(10));
        let secret = "ab".repeat(32);
        store.devices_store("boxa", &secret).unwrap();
        store.devices_set_remembered_cert("boxa", &secret, &first).unwrap();
        assert!(store.devices_set_remembered_cert("boxa", &secret, &other).is_err(), "another key on the record");
        assert!(store.devices_set_remembered_cert("boxa", &"cd".repeat(32), &first).is_err(), "another ceremony's secret");
        assert_eq!(store.device_cert_for("boxa").map(|c| c.device_pub), Some(first.device_pub));
        // The same name again with a NEW secret is a new record (suffixed);
        // the first record keeps its key.
        let (stored, _) = remember_received(&store, &dir, "boxa", &"cd".repeat(32), Some(&other), now_utc_secs()).unwrap();
        assert_ne!(stored, "boxa");
        assert_eq!(store.device_cert_for("boxa").map(|c| c.device_pub), Some(first.device_pub));
        assert_eq!(store.device_cert_for(&stored).map(|c| c.device_pub), Some(other.device_pub));
        assert!(ask(&dir, &me, &other.device_pub, Verb::Files).allowed);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
