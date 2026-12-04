//! Security decisions in the CLI that no test pinned.
//!
//! Found by the mutation probe (.github/workflows/mutants.yml): each test kills
//! mutants the existing suite let survive, and each states the property it
//! protects. A separate module (one `mod` line in main.rs) so it merges
//! independently of the files it exercises.
//!
//! Tests that read the process-global config dir hold `lock_test_config` for
//! their whole body, like every other such test in this crate.

use crate::identity::{self, DeviceCert, UserKey};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn unique_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!(
        "fil-pins-{label}-{}-{nanos:x}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Run `f` with TUNLION_CONFIG_DIR pointing at a fresh directory.
fn with_cfg<T>(f: impl FnOnce(&Path) -> T) -> T {
    let _guard = crate::tests::lock_test_config();
    let dir = unique_dir("cfg");
    // SAFETY: the lock above makes this the only test touching the variable.
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&dir)));
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
    match r {
        Ok(v) => v,
        Err(e) => std::panic::resume_unwind(e),
    }
}

fn write_devices(dir: &Path, v: Value) {
    std::fs::write(dir.join("devices.json"), serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

fn rand32() -> [u8; 32] {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut b).unwrap();
    b
}

fn user() -> UserKey {
    UserKey::from_seed(&rand32()).unwrap()
}

fn cert(u: &UserKey, device: [u8; 32]) -> DeviceCert {
    DeviceCert::certify(u, device, identity::now_secs(), identity::CERT_TTL_SECS).unwrap()
}



// ---------------------------------------------------------------------------
// Legacy device store: grant, revoke, deny
// ---------------------------------------------------------------------------




// ---------------------------------------------------------------------------
// Devices store guards
// ---------------------------------------------------------------------------

/// A name is pinned by another device exactly when a record under that name
/// carries a certificate for a different device key. Enrollment uses this to
/// suffix instead of re-anchoring someone else's record.
#[test]
fn name_pinned_by_other_names_only_a_different_key_under_that_name() {
    use crate::devices_store::name_pinned_by_other;
    with_cfg(|dir| {
        let u = user();
        let (a, b) = (rand32(), rand32());
        write_devices(
            dir,
            json!([
                {"name": "laptop", "secret": "s1", "deviceCert": cert(&u, a).to_json()},
                {"name": "phone", "secret": "s2"}
            ]),
        );
        assert!(name_pinned_by_other("laptop", &hex::encode(b)), "a different key took a pinned name");
        assert!(!name_pinned_by_other("laptop", &hex::encode(a)), "the pinned key itself was refused");
        assert!(!name_pinned_by_other("desk", &hex::encode(b)), "an unused name reads as pinned");
    })
}

/// A devices.json that cannot be read is never overwritten: rewriting it from
/// an empty list would erase every pairing and every recorded revoke.
#[test]
fn unreadable_devices_store_is_not_overwritten() {
    with_cfg(|dir| {
        let p = dir.join("devices.json");
        let garbage = vec![0xffu8, 0xfe, 0x00, 0x7b];
        std::fs::write(&p, &garbage).unwrap();
        let r = crate::devices_store::with_devices_mut(|arr| {
            arr.push(json!({"name": "intruder"}));
            Ok(())
        });
        assert!(r.is_err(), "a write proceeded over an unreadable store");
        assert_eq!(std::fs::read(&p).unwrap(), garbage, "the unreadable store was replaced");
    })
}


/// A new device whose name collides (case-insensitively) with existing ones
/// lands on a fresh suffixed name and never on an existing record.
#[test]
fn colliding_new_device_gets_a_fresh_name() {
    let mut arr = vec![
        json!({"name": "Laptop", "secret": "s1"}),
        json!({"name": "laptop-2", "secret": "s2"}),
    ];
    let got = crate::devices_store::upsert_peer_record(&mut arr, "laptop", Some("s3"), None, None, None, None, None);
    assert_eq!(got, "laptop-3");
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0]["secret"], "s1");
    assert_eq!(arr[1]["secret"], "s2");
}

// ---------------------------------------------------------------------------
// Cap store: the header consulted is the requested resource's
// ---------------------------------------------------------------------------




// ---------------------------------------------------------------------------
// Cap store read cache
// ---------------------------------------------------------------------------




// ---------------------------------------------------------------------------
// Signed bounded grants
// ---------------------------------------------------------------------------


// ---------------------------------------------------------------------------
// Live capability cut (`tunlion revoke <device> shell` on a live L2 stream)
// ---------------------------------------------------------------------------




