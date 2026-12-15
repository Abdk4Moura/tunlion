//! Action-first setup against isolated stores, never a user's daemon/config.
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

struct Store(PathBuf);
impl Store {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!("tunlion-access-bootstrap-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_tunlion"))
            .args(args)
            .env("TUNLION_CONFIG_DIR", &self.0)
            .env("HOME", &self.0)
            .env("USERPROFILE", &self.0)
            .env("TUNLION_NONINTERACTIVE", "1")
            .env_remove("TUNLION_NO_IMPLICIT_INIT")
            .output().unwrap()
    }
}
impl Drop for Store {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

/// Silent minting is gone (a8e60322: an owner key needs its recovery phrase
/// shown and saved, so it cannot happen as a side effect). A non-interactive
/// `add` on a fresh store refuses with the no-identity exit code and leaves
/// no identity, no invitation and no daemon behind.
#[test]
fn add_on_a_fresh_store_refuses_and_mints_nothing() {
    let store = Store::new();
    let invite = store.0.join("first.invite");
    let result = store.run(&["add", "--for", "device", "--out", invite.to_str().unwrap(), "--json"]);
    assert_eq!(result.status.code(), Some(9), "the no-identity exit code: {}", String::from_utf8_lossy(&result.stderr));
    assert!(String::from_utf8_lossy(&result.stderr).contains("tunlion setup"), "it names the way forward");
    assert!(!store.0.join("access").exists(), "add minted an identity");
    assert!(!invite.exists(), "add wrote an invitation");
    assert!(!store.0.join("up.pid").exists(), "noninteractive add started a daemon");
    assert!(!store.0.join(filament_peerloop::recv::store::DEVICES_FILE).exists(), "a refused add remembered a device");
}

#[test]
fn read_only_and_invalid_add_do_not_mint_identity() {
    let store = Store::new();
    for args in [vec!["id", "--json"], vec!["devices", "--json"],
        vec!["add", "--for", "device", "--expires", "invalid", "--out", "unused.invite"]] {
        let _ = store.run(&args);
        assert!(!store.0.join("access").exists(), "inspection or invalid input created keys: {args:?}");
    }
}

#[test]
fn joined_identity_is_not_replaced_by_bootstrap() {
    let store = Store::new();
    let cert = store.0.join("identity/device-cert.json");
    std::fs::create_dir(cert.parent().unwrap()).unwrap();
    // The key bootstrap guards even an unreadable/corrupt joined certificate:
    // it cannot turn a failed load into a fresh owner identity.
    std::fs::write(&cert, b"existing joined certificate").unwrap();
    let out = store.0.join("not-created.invite");
    let result = store.run(&["add", "--for", "device", "--out", out.to_str().unwrap(), "--json"]);
    assert!(!result.status.success());
    assert!(!store.0.join("access").exists());
    assert!(!out.exists());
    assert_eq!(std::fs::read(cert).unwrap(), b"existing joined certificate");
}

#[test]
fn concurrent_first_adds_mint_nothing() {
    let store = Store::new();
    let first = store.0.join("concurrent-first.invite");
    let second = store.0.join("concurrent-second.invite");
    std::thread::scope(|scope| {
        let a = scope.spawn(|| store.run(&["add", "--for", "device", "--out", first.to_str().unwrap(), "--json"]));
        let b = scope.spawn(|| store.run(&["add", "--for", "device", "--out", second.to_str().unwrap(), "--json"]));
        for result in [a.join().unwrap(), b.join().unwrap()] {
            assert_eq!(result.status.code(), Some(9), "{}", String::from_utf8_lossy(&result.stderr));
        }
    });
    assert!(!store.0.join("access").exists(), "concurrent adds minted an identity");
    assert!(!first.exists() && !second.exists(), "a refused add wrote an invitation");
}
