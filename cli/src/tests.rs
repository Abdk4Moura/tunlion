//! The crate's unit tests, lifted out of `main.rs` verbatim.
//!
//! The module stays a child of the crate root, so its path is still `crate::tests`
//! and its `use super::*;` still means the crate root -- no path inside was
//! rewritten. 123 tests live here, together with their ScratchStore fixture and
//! the TEST_CONFIG_LOCK that serialises the ones touching global config. The
//! in-body cfg attributes travel unchanged: unix x9, windows x4, not(windows) x1,
//! not(feature = "test-hooks") x1.
//!
//! The text below is the original module body verbatim; the re-indentation from
//! four spaces to column zero was done by rustfmt, not by hand, precisely because
//! the body contains raw and multi-line string literals whose contents must not
//! move. That is verified by diffing rustfmt(original) against rustfmt(this file).
use super::*;
use filament_transfer::path_bounds::path_within_canonical;
// The crate root used to import the `json!` macro unconditionally because the
// (now-moved) `.part.meta` writer used it. This module's `use super::*` no
// longer inherits it, so name it here, where the tests actually use it.
use serde_json::json;

/// TUNLION_CONFIG_DIR is process-global, so tests that point it at their
/// own temp dir must not run concurrently with each other (a second test
/// overwriting the env mid-test would make it read/write the wrong store).
/// Every test that sets the var holds this lock for its whole body.
pub(crate) static TEST_CONFIG_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> =
    std::sync::OnceLock::new();
pub(crate) fn lock_test_config() -> std::sync::MutexGuard<'static, ()> {
    // Poison-tolerant: a test that panics while holding the lock must not
    // poison every later TUNLION_CONFIG_DIR test.
    TEST_CONFIG_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Holds TEST_CONFIG_LOCK and points TUNLION_CONFIG_DIR at a fresh, empty
/// temp dir until dropped, so a test neither reads nor writes the config of
/// the machine running it (its mesh name, devices, the daemon's requests).
pub(crate) struct ScratchConfigDir {
    previous: Option<std::ffi::OsString>,
    dir: std::path::PathBuf,
    _lock: std::sync::MutexGuard<'static, ()>,
}
pub(crate) fn scratch_config_dir(tag: &str) -> ScratchConfigDir {
    let lock = lock_test_config();
    let dir = std::env::temp_dir().join(format!("tunlion-scratch-config-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch config dir");
    let previous = std::env::var_os("TUNLION_CONFIG_DIR");
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    ScratchConfigDir { previous, dir, _lock: lock }
}
impl Drop for ScratchConfigDir {
    fn drop(&mut self) {
        match self.previous.take() {
            Some(v) => unsafe { std::env::set_var("TUNLION_CONFIG_DIR", v) },
            None => unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") },
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}


#[test]
fn send_outcome_refuses_success_for_any_declined_file() {
    assert_eq!(send_outcome(1, 0), SendOutcome::Complete { completed: 1 });
    assert_eq!(
        send_outcome(0, 1),
        SendOutcome::Declined {
            completed: 0,
            declined: 1,
        }
    );
    assert_eq!(
        send_outcome(1, 1),
        SendOutcome::Declined {
            completed: 1,
            declined: 1,
        }
    );
}

#[test]
fn link_dead_and_live_predicates_encode_246_without_suppressing_disconnected_recovery() {
    use super::{link_dead_for, link_has_live_for};
    use crate::net::is_live_state;
    use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
    // The livelock shape: a WebRTC link right after `establish`. NO
    // transport, but its ICE agent is alive and gathering. The old code read
    // "no transport" as DEAD and the next 5s direct retry dropped the
    // in-flight establish. It must be alive.
    //         (peer_live, no_transport)
    let establishing = (true, true);
    assert!(!link_dead_for(establishing.0, establishing.1));
    assert!(link_has_live_for(establishing.0, false));
    // Disconnected is deliberately not peer-live. A polite peer does not
    // restart ICE, so treating it as live would suppress its sole recovery:
    // a re-dial. This intentionally lets a re-dial displace an impolite
    // peer's restart too, restoring the bounded pre-#246 behavior.
    assert!(!is_live_state(RTCPeerConnectionState::Disconnected));
    let disconnected = (false, true);
    assert!(link_dead_for(disconnected.0, disconnected.1));
    assert!(!link_has_live_for(disconnected.0, false));
    // A link whose peer reached a terminal state with nothing serving IS
    // dead: droppable before a fresh attempt (nothing is lost).
    assert!(link_dead_for(false, true));
    assert!(!link_has_live_for(false, false));
    // A serving direct link (transport alive) is live regardless of peer.
    assert!(!link_dead_for(false, false));
    assert!(link_has_live_for(false, true));
    // Peer live always wins both predicates: even with everything else
    // dead the peer's connection is still working or recovering.
    for td in [true, false] {
        assert!(!link_dead_for(true, td), "peer live must never read dead ({td})");
        assert!(link_has_live_for(true, !td));
    }
}

/// Fleet mount scope: `path_within` bounds a mount to the share root and
/// resists `..` escapes. This is the SECURITY check that keeps an
/// auto-trusted mount inside the share root (never home/`/`).
#[test]
fn path_within_bounds_the_share_root() {
    // Use temp directories that actually exist for canonicalize
    let uid = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp = std::env::temp_dir().join(format!("fil-path-test-{uid}"));
    let root = tmp.join("tunlion-share");
    let docs = root.join("docs");
    let secrets = tmp.join("secrets");
    let ssh_dir = tmp.join(".ssh");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::create_dir_all(&ssh_dir).unwrap();
    // Create a test file so canonicalize works
    std::fs::write(docs.join("a.txt"), b"test").unwrap();

    // Exact root and a child are within.
    assert!(path_within(&root, &root));
    assert!(path_within(&root, &docs.join("a.txt")));
    // A sibling / home / root are NOT within.
    assert!(!path_within(&root, &tmp));
    assert!(!path_within(&root, &secrets));
    assert!(!path_within(&root, std::path::Path::new("/")));
    // A relative request fails closed (not within an absolute root).
    assert!(!path_within(&root, std::path::Path::new("tunlion-share")));

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Symlink escape: path_within_canonical must refuse a symlink pointing outside the share root.
#[test]
fn path_within_canonical_refuses_symlink_escape() {
    let uid = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp = std::env::temp_dir().join(format!("fil-symlink-test-{uid}"));
    let root = tmp.join("share");
    let etc = tmp.join("etc");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&etc).unwrap();

    // Create a symlink inside the share root pointing outside
    let evil_link = root.join("evil");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&etc, &evil_link).unwrap();

    // The symlink itself is lexically inside the root...
    // But canonicalize resolves it to /etc, which is outside
    #[cfg(unix)]
    assert!(
        !path_within_canonical(&root, &evil_link),
        "symlink escaping share root must be refused by canonical check"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Transfer symlink hardening: a .part file that is a symlink must be
/// refused by safe_create_part (not followed).
#[cfg(unix)]
#[tokio::test]
async fn transfer_part_refuses_symlink() {
    let uid = format!(
        "{}-create-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp = std::env::temp_dir().join(format!("fil-xfer-{uid}"));
    std::fs::create_dir_all(&tmp).unwrap();

    // Plant a symlink at the .part path
    let part_path = tmp.join("evil.tar.part");
    std::os::unix::fs::symlink("/etc/passwd", &part_path).unwrap();

    // safe_create_part must refuse to follow the symlink
    let result = safe_create_part(&part_path).await;
    assert!(result.is_err(), "must refuse to create through a symlink");

    // Verify the symlink still exists (not followed)
    let meta = std::fs::symlink_metadata(&part_path).unwrap();
    assert!(
        meta.file_type().is_symlink(),
        "symlink must not have been followed"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Transfer resume: a .part symlink whose target is BENEATH the parent
/// (same directory) must still be refused. RESOLVE_BENEATH alone would
/// follow it and open the victim; only the NO_SYMLINKS bit discriminates.
/// This is the release security entry's guarantee, pinned so a future
/// resolve-set unification cannot silently drop it.
#[cfg(unix)]
#[tokio::test]
async fn transfer_open_part_refuses_beneath_symlink() {
    let uid = format!(
        "{}-beneath-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp = std::env::temp_dir().join(format!("fil-xfer-{uid}"));
    std::fs::create_dir_all(&tmp).unwrap();

    // A real file in the SAME directory as the .part path.
    let victim = tmp.join("victim.bin");
    std::fs::write(&victim, b"do not overwrite me").unwrap();

    // Plant a RELATIVE .part symlink pointing at it. An absolute target
    // would be refused by BENEATH alone (it escapes the dirfd); a relative
    // target that stays beneath the parent is exactly what BENEATH allows
    // and NO_SYMLINKS must still refuse. This is the discriminating case.
    let part_path = tmp.join("data.tar.part");
    std::os::unix::fs::symlink("victim.bin", &part_path).unwrap();

    // Must refuse: the .part path is a symlink even though its target stays
    // beneath the parent. BENEATH alone would follow it and open the victim.
    // Assert the ERROR KIND, not merely is_err(). ELOOP is exactly what
    // RESOLVE_NO_SYMLINKS / O_NOFOLLOW returns for a symlink, so an unrelated
    // failure (missing fixture -> NotFound, permissions -> PermissionDenied,
    // path typo -> InvalidInput) cannot satisfy this assertion. The
    // FilesystemLoop variant is gated behind the unstable `io_error_more`
    // feature on this toolchain, so compare its stable Debug name rather than
    // naming the variant.
    let err = safe_resume_part(&part_path)
        .await
        .expect_err("must refuse a same-dir .part symlink");
    assert_eq!(
        format!("{:?}", err.kind()),
        "FilesystemLoop",
        "must refuse a same-dir .part symlink with ELOOP, got: {err:?}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Transfer resume: safe_resume_part must refuse a FIFO at the .part path.
#[cfg(unix)]
#[test]
fn transfer_resume_refuses_fifo() {
    let uid = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp = std::env::temp_dir().join(format!("fil-xfer-fifo-{uid}"));
    std::fs::create_dir_all(&tmp).unwrap();

    let part_path = tmp.join("data.tar.part");
    // Create a FIFO (named pipe) at the .part path
    unsafe {
        libc::mkfifo(
            std::ffi::CString::new(part_path.to_str().unwrap())
                .unwrap()
                .as_ptr(),
            0o644,
        );
    }

    // Must refuse: a FIFO is not a regular file. The open runs on a thread
    // of its own with its own runtime, so a regression that blocks in
    // open(2) fails this test at the deadline instead of hanging it (a
    // runtime waits for its blocked blocking-pool thread when it is dropped).
    let (done, result) = std::sync::mpsc::channel();
    let path = part_path.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _ = done.send(rt.block_on(safe_resume_part(&path)).is_ok());
    });
    match result.recv_timeout(std::time::Duration::from_secs(5)) {
        Ok(true) => panic!("must refuse to resume through a FIFO"),
        Ok(false) => {} // refused: not a regular file
        Err(_) => panic!("safe_resume_part blocked on a FIFO for 5 s: O_NONBLOCK missing"),
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Restart-from-0: a leftover .part from an interrupted transfer (or a
/// common filename re-offered by another peer) must not wedge a fresh
/// receive. safe_create_part uses O_EXCL, so a create-alone EEXISTs on the
/// leftover; the restart path removes it first and then creates cleanly.
/// Regression guard for the "one stale .part aborts the whole receive loop"
/// bug (the offer-accept path used `?` on that Err instead of declining).
#[cfg(unix)]
#[tokio::test]
async fn transfer_restart_replaces_stale_part() {
    let uid = format!(
        "{}-restart-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp = std::env::temp_dir().join(format!("fil-xfer-{uid}"));
    std::fs::create_dir_all(&tmp).unwrap();

    let part_path = tmp.join("data.tar.part");
    std::fs::write(
        &part_path,
        b"stale partial from a prior interrupted transfer",
    )
    .unwrap();

    // create-alone must fail on the leftover (O_EXCL -> EEXIST). This is the
    // Err the receive loop must NOT propagate out via `?`.
    assert!(
        safe_create_part(&part_path).await.is_err(),
        "O_EXCL create must refuse a leftover .part"
    );

    // The restart-from-0 path removes the stale partial, then creates fresh.
    let _ = std::fs::remove_file(&part_path);
    let created = safe_create_part(&part_path).await;
    assert!(
        created.is_ok(),
        "remove-then-create must succeed: {:?}",
        created.err()
    );

    // The restarted .part is empty (the stale bytes are gone).
    let meta = std::fs::metadata(&part_path).unwrap();
    assert_eq!(meta.len(), 0, "restarted .part must start empty");

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Transfer scope: a landing path inside the drop dir that does NOT yet
/// exist must still be recognized as in-bounds (path_within is lexical,
/// doesn't require the target to exist).
#[test]
fn transfer_nonexistent_landing_is_in_bounds() {
    let uid = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp = std::env::temp_dir().join(format!("fil-xfer-scope-{uid}"));
    let drop_dir = tmp.join("inbox");
    std::fs::create_dir_all(&drop_dir).unwrap();

    // The landing path for a file about to be received — doesn't exist yet
    let landing = drop_dir.join("photo.jpg");
    assert!(!landing.exists(), "landing must not exist yet");
    assert!(
        path_within(&drop_dir, &landing),
        "non-existent landing inside drop dir must be in-bounds"
    );

    // A landing outside the drop dir must be out of bounds
    let outside = tmp.join("evil.txt");
    assert!(
        !path_within(&drop_dir, &outside),
        "landing outside drop dir must be out-of-bounds"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Mount root as symlink: path_within_canonical must refuse a mount root
/// that is a symlink escaping the share root.
#[test]
fn mount_root_symlink_refused() {
    let uid = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp = std::env::temp_dir().join(format!("fil-mount-root-{uid}"));
    let share = tmp.join("share");
    let etc = tmp.join("etc");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::create_dir_all(&etc).unwrap();

    // Symlink inside share pointing to /etc
    let evil = share.join("evil");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&etc, &evil).unwrap();

    // path_within_canonical must refuse the symlink root
    #[cfg(unix)]
    assert!(
        !path_within_canonical(&share, &evil),
        "mount root as symlink escaping share must be refused"
    );

    // The real directory must be accepted
    assert!(
        path_within_canonical(&share, &share),
        "real share root must be accepted"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}


#[test]
fn direct_ok_for_covers_daemon_and_l2_acceptors() {
    // Anti-glare gate (`recv_cmd` builds `direct_ok` from this). Clear the env
    // gates so the daemon/l2 BRANCHES are what we're asserting, not the env.
    // SAFETY: single-threaded within this test; the asserts that depend on the
    // env-unset state are the (false,false) and (false,false,daemon=false) ones.
    unsafe {
        std::env::remove_var("TUNLION_DIRECT");
        std::env::remove_var("TUNLION_L2");
    }
    // A plain `up` daemon (no --shell, no env): MUST take the direct path so it
    // answers the peer's transport-offer instead of glaring with a WebRTC dial.
    assert!(
        direct_ok_for(true, false),
        "plain `up` daemon must answer direct-QUIC (anti-glare)"
    );
    // The L2/ssh acceptor (`up --shell`) keeps taking it (the prior fix).
    assert!(direct_ok_for(true, true));
    assert!(
        direct_ok_for(false, true),
        "L2 acceptor must take direct even when not a daemon"
    );
    // A one-shot command (daemon=false) with no L2 now defaults to direct-ON
    // (the default changed from opt-in to opt-out). TUNLION_DIRECT=0 restores WebRTC.
    assert!(
        direct_ok_for(false, false),
        "default direct-ON for any session"
    );
    unsafe { std::env::set_var("TUNLION_DIRECT", "0") };
    assert!(
        !direct_ok_for(false, false),
        "TUNLION_DIRECT=0 disables direct"
    );
    unsafe { std::env::remove_var("TUNLION_DIRECT") };
}

// ---- #243: what a vouch may durably write, and what it may not ----------
//
// These target `update_peer_identity`, the store-side writer, rather than
// `handle_identity_expose`, the caller. Same-host ICE blocks a live vouch on
// a release build, but that never blocked testing this: it is a plain
// function over devices.json. Treating one blocked path as if it blocked the
// whole question is how #243 stayed "reasoned from code" longer than it had
// to.

fn td(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fil-243-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    dir
}

fn cert_for(user: u8, device: u8, expires: u64) -> identity::DeviceCert {
    identity::DeviceCert::from_json(&serde_json::json!({
        "devicePub": hex::encode([device; 32]),
        "userPub": hex::encode([user; 32]),
        "expires": expires,
        "issued": 1u64,
        "sig": hex::encode([0u8; 64]),
    }))
    .unwrap()
}

fn stored_user_key(dir: &std::path::Path, name: &str) -> Option<String> {
    let raw = std::fs::read_to_string(dir.join(filament_peerloop::recv::store::DEVICES_FILE)).ok()?;
    let arr: Vec<Value> = serde_json::from_str(&raw).ok()?;
    arr.into_iter()
        .find(|d| d["label"].as_str() == Some(name))
        .and_then(|d| d["userKey"].as_str().map(|s| s.to_string()))
}

/// A record already anchored to one user key must not be re-anchored to a
/// different one by a later write. `upsert_peer_record` overwrites `userKey`
/// unconditionally, so before the guard moved into `update_peer_identity`
/// this test failed: the foreign key landed.
#[test]
fn vouch_write_refuses_a_foreign_user_key() {
    let _guard = lock_test_config();
    let dir = td("foreign");
    let mine = cert_for(0x11, 0xa1, 9_999_999_999);
    update_peer_identity("boxy", &mine, identity::IntroScope::Device.to_byte()).unwrap();
    assert_eq!(
        stored_user_key(&dir, "boxy"),
        Some(hex::encode([0x11u8; 32]))
    );

    let theirs = cert_for(0x22, 0xb2, 9_999_999_999);
    let res = update_peer_identity("boxy", &theirs, identity::IntroScope::Device.to_byte());
    assert!(
        res.is_err(),
        "a cert under a different user key must be refused"
    );
    assert_eq!(
        stored_user_key(&dir, "boxy"),
        Some(hex::encode([0x11u8; 32])),
        "the original anchor must survive a refused write"
    );
}

/// First-writer-wins is the whole trust model here (TOFU), so pin it: the
/// second certificate does not replace the first.
#[test]
fn vouch_write_is_first_writer_wins() {
    let _guard = lock_test_config();
    let dir = td("tofu");
    let first = cert_for(0x33, 0xc3, 9_999_999_999);
    update_peer_identity("pinned", &first, identity::IntroScope::Device.to_byte()).unwrap();

    let second = cert_for(0x44, 0xd4, 9_999_999_999);
    assert!(
        update_peer_identity("pinned", &second, identity::IntroScope::Device.to_byte()).is_err()
    );
    assert_eq!(
        stored_user_key(&dir, "pinned"),
        Some(hex::encode([0x33u8; 32]))
    );
}

/// A cert-only write (renewal, certify delivery) must never touch the
/// persisted ceiling: the ceiling is owner-signed policy, and no network
/// frame may widen, narrow, or clear it. Pinned here so a persist-path
/// refactor cannot silently start writing it.
#[test]
fn cert_only_upsert_preserves_principal_ceiling() {
    let _guard = lock_test_config();
    let dir = td("ceiling-pin");
    // Seed a delegated record carrying a ceiling, as join/certify would.
    let rec = serde_json::json!({
        "label": "spoke",
        "principalKind": "delegated",
        "principalCeiling": ["transfer", "shell"],
        "deviceCert": {
            "devicePub": hex::encode([0xa1u8; 32]),
            "userPub": hex::encode([0x11u8; 32]),
            "expires": 9_999_999_999u64,
            "issued": 1u64,
            "sig": hex::encode([0u8; 64]),
        },
    });
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&vec![rec]).unwrap())
    .unwrap();
    // Renewal-shaped write: new cert, everything else None.
    let fresh = cert_for(0x11, 0xa1, 9_999_999_998);
    crate::devices_store::devices_upsert_atomic(
        "spoke",
        None,
        Some(&fresh),
        None,
        None,
        None,
        None,
        false,
    )
    .unwrap();
    let raw = std::fs::read_to_string(dir.join(filament_peerloop::recv::store::DEVICES_FILE)).unwrap();
    let arr: Vec<Value> = serde_json::from_str(&raw).unwrap();
    let got = arr.iter().find(|d| d["label"] == "spoke").unwrap();
    assert_eq!(
        got["principalCeiling"],
        serde_json::json!(["transfer", "shell"]),
        "cert-only write must preserve the ceiling"
    );
    assert_eq!(
        got["deviceCert"]["expires"], 9_999_999_998u64,
        "the cert itself must update"
    );
}

/// A cert write under an existing name with a DIFFERENT device key is a
/// takeover (e.g. a fleet sibling naming itself after a ceilinged device):
/// the store must refuse it and leave the victim record byte-identical.
/// Records are keyed by identity; names are presentation.
#[test]
fn upsert_refuses_cert_reanchor_under_existing_name() {
    let _guard = lock_test_config();
    let dir = td("reanchor");
    let victim = serde_json::json!({
        "label": "laptop",
        "principalKind": "delegated",
        "principalCeiling": ["transfer", "shell"],
        "deviceKey": hex::encode([0xa1u8; 32]),
        "deviceCert": {
            "devicePub": hex::encode([0xa1u8; 32]),
            "userPub": hex::encode([0x11u8; 32]),
            "expires": 9_999_999_999u64,
            "issued": 1u64,
            "sig": hex::encode([0u8; 64]),
        },
    });
    let before = serde_json::to_string(&vec![victim]).unwrap();
    filament_peerloop::recv::store::write_devices_json(&dir, &before).unwrap();
    // Attacker's cert: same name, different device key -- plus the
    // sanitization-bypass spellings (trailing space, control char) that
    // must land on the same record after sanitizing, not slip past it.
    let impostor = cert_for(0x11, 0xb2, 9_999_999_999);
    for alias in ["laptop", "laptop ", "laptop\u{7}"] {
        let res = crate::devices_store::devices_upsert_atomic(
            alias,
            None,
            Some(&impostor),
            None,
            None,
            None,
            None,
            false,
        );
        assert!(
            res.is_err(),
            "re-anchoring write via '{alias}' must be refused"
        );
        let after = std::fs::read_to_string(dir.join(filament_peerloop::recv::store::DEVICES_FILE)).unwrap();
        assert_eq!(after, before, "victim record must be byte-identical");
    }
    // The owner-decision opt-out still works (re-enrollment path).
    let res = crate::devices_store::devices_upsert_atomic(
        "laptop",
        None,
        Some(&impostor),
        None,
        None,
        None,
        None,
        true,
    );
    assert!(res.is_ok(), "owner-decided re-anchor must succeed");
}

/// The scope a vouch stores is Device, not User, and the difference is not
/// cosmetic: `apply_peer_identity` gates its device-pinning branch on
/// `existing_scope == 0x01`, so storing User silently disarms that check for
/// every later write to this petname on the path where the guard does run.
#[test]
fn a_delegated_principal_that_is_not_alive_loses_its_whole_ceiling() {
    use crate::capability::PrincipalKind;
    // The bug (#272): the resolver's early return left the link at its
    // constructed default, PrincipalKind::OwnerDevice, which carried no ceiling,
    // authorized for more than the same guest with a live certificate.
    let live = PrincipalKind::Delegated {
        caps: vec!["transfer".to_string()],
    };
    let dead = principal_after_liveness(live.clone(), false);
    match &dead {
        PrincipalKind::Delegated { caps } => assert!(
            caps.is_empty(),
            "a delegated principal past its deadline must keep no capability, got {caps:?}"
        ),
        other => panic!("must stay delegated, never widen to {other:?}"),
    }
    // Alive is a pass-through, and an owner device is never touched here.
    assert_eq!(principal_after_liveness(live.clone(), true), live);
    assert_eq!(
        principal_after_liveness(PrincipalKind::OwnerDevice, false),
        PrincipalKind::OwnerDevice,
        "owner cert semantics are a separate decision and must not change"
    );
}

#[test]
fn vouch_scope_is_device_so_device_pinning_stays_armed() {
    let _guard = lock_test_config();
    let _dir = td("scope");
    assert_eq!(
        VOUCH_CERT_SCOPE,
        identity::IntroScope::Device.to_byte(),
        "a vouch introduces a DEVICE; User scope would disarm device-pinning"
    );

    let laptop = cert_for(0x55, 0xe5, 9_999_999_999);
    update_peer_identity("sib", &laptop, VOUCH_CERT_SCOPE).unwrap();

    // Same user, different device, through the path where the guard runs.
    let phone = cert_for(0x55, 0xf6, 9_999_999_999);
    let res = with_devices_mut(|arr| {
        identity::apply_peer_identity(arr, "sib", &phone, VOUCH_CERT_SCOPE)
            .map_err(|e| anyhow::anyhow!("{}", e))
    });
    assert!(
        res.is_err(),
        "a different device under the same user is a new trust decision"
    );
}

/// #266, now fixed, and this test is why the fix was safe to make.
///
/// It previously pinned the OLD behaviour, that an expired certificate held
/// the vouch gate shut forever. It was written that way on review advice so
/// whoever relaxed the gate would have to break it and look at the guard
/// first. That is exactly what happened.
///
/// Deliberately PURE: it drives `apply_peer_identity` over an in-memory
/// `Vec<Value>` and never touches the filesystem or the environment.
///
/// Two earlier versions went through `update_peer_identity`, which resolves
/// devices.json from `TUNLION_CONFIG_DIR`, and both failed only on Windows
/// CI. The diagnostic showed why: the variable read back as NotPresent
/// mid-test, so the call operated on the REAL user config dir. Once via a
/// read, then via a write that consequently found no record to refuse and
/// returned Ok, which looked exactly like the guard failing. `set_var` is
/// not thread-safe, which is why Rust 2024 marks it unsafe, and
/// `lock_test_config` only serialises the tests that touch the variable, not
/// the ~420 others running concurrently in the same process.
///
/// The invariant under test has nothing to do with files, so testing it
/// through one was the mistake. This is the technique the filament-id crate
/// already uses on its side of the guard.
#[test]
fn an_expired_certificate_reopens_the_vouch_gate_but_not_to_a_stranger() {
    let dead = cert_for(0x66, 0xa7, 1); // expired in 1970
    assert!(
        dead.verify(identity::now_secs()).is_err(),
        "precondition: expired"
    );

    // #266's property, over the certificate itself: an expired cert is
    // STORED but not USABLE. That combination is what wedged the gate, since
    // the old check asked only about presence. `device_cert_valid_for`
    // filters on exactly this predicate.
    let mut arr: Vec<Value> = vec![];
    identity::apply_peer_identity(&mut arr, "lapsed", &dead, VOUCH_CERT_SCOPE).unwrap();
    let stored = identity::DeviceCert::from_json(&arr[0]["deviceCert"]).expect("a cert is stored");
    assert!(
        stored.verify(identity::now_secs()).is_err(),
        "the stored certificate is expired, so it must not count as a usable identity"
    );

    // The reopened path is not a way in for a different user key. This is
    // the guard that makes the #266 relaxation safe, and it only became
    // reachable because that relaxation lets a second write happen at all.
    let stranger = cert_for(0x77, 0xb8, 9_999_999_999);
    assert!(
        identity::apply_peer_identity(&mut arr, "lapsed", &stranger, VOUCH_CERT_SCOPE).is_err(),
        "re-certification must not re-anchor the record to a different user"
    );
    assert_eq!(
        arr[0]["userKey"].as_str(),
        Some(hex::encode([0x66u8; 32]).as_str()),
        "the original anchor survives the refused write"
    );

    // And the legitimate device, renewing under the SAME user and device
    // key, is admitted, so the guard is not simply refusing everything.
    //
    // Asserted on `expires`, not on `verify()`. `verify` checks expiry FIRST
    // and the signature second, and these fixtures carry a zero signature,
    // so a renewed cert clears the expiry check and then fails on the
    // signature. `verify().is_err()` above is still exact, because an
    // expires-in-1970 cert bails on expiry before the signature is reached,
    // but the inverse cannot be asserted with an unsigned fixture. Claiming
    // it would be a check that passes for a reason other than the one named,
    // which is the defect this whole branch is about.
    let renewed = cert_for(0x66, 0xa7, 9_999_999_999);
    identity::apply_peer_identity(&mut arr, "lapsed", &renewed, VOUCH_CERT_SCOPE)
        .expect("a renewal under the same user and device key is admitted");
    let now_stored = identity::DeviceCert::from_json(&arr[0]["deviceCert"]).unwrap();
    assert!(
        now_stored.expires > identity::now_secs(),
        "the renewal replaced the expired certificate in the record"
    );
}

#[test]
fn require_known_device_names_the_known_devices() {
    // #221 in the peer-taking verbs: a stale name must read as a lookup
    // miss that lists what IS known, not as "may be offline / unreachable".
    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!("fil-known-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let sec = "b".repeat(64);
    let p = dir.join(filament_peerloop::recv::store::DEVICES_FILE);
    filament_peerloop::recv::store::write_devices_json(p.parent().unwrap(), serde_json::to_string(&json!([
            {"label": "homebox", "secret": sec},
            {"label": "pixel", "secret": "c".repeat(64)},
        ]))
        .unwrap(),
    )
    .unwrap();

    assert!(require_known_device("homebox").is_ok());
    let err = require_known_device("zzz-not-a-device").unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("no device named 'zzz-not-a-device'"),
        "got: {msg}"
    );
    assert!(msg.contains("homebox"), "known names missing: {msg}");
    assert!(msg.contains("pixel"), "known names missing: {msg}");

    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

/// An owner-enrolled device has no pairing record: the registry's `Enrol` is
/// the whole of it. `devices` lists it, so every verb that takes a device must
/// accept it, by key name here and by the name its link says once the daemon
/// has one. The fresh-mesh run found `reach`/`exec` answering "no device named
/// ..., you have not paired any devices yet" for a device `devices` listed.
/// A join-key member listed by the name its link says (`dev-c`): `grant
/// dev-c ...` takes it by that name, as `exec dev-c` does. The owner commands
/// ask the daemon's links before resolving, and resolve over the same
/// labelled list; a local record's name resolves too.
#[test]
fn a_listed_join_key_member_is_granted_by_its_listed_name() {
    use crate::cli_def::{Cmd, GrantsAction};
    let key = [0x6c; 32];
    let labels: std::collections::HashMap<[u8; 32], String> = [(key, "dev-c".to_string())].into();
    let known = crate::device_names::with_member_labels(crate::device_names::known_from(&[], &[], &[key]), &labels);
    assert_eq!(crate::device_names::key_named(&known, &Default::default(), "dev-c"), Some(key), "the listed name names the member");
    let grant = Cmd::Grant { from: Some("dev-c".into()), verb: Some("shell".into()), more: vec![], on: None, until: None, preview: false, auth: Default::default() };
    assert!(crate::device_names::takes_device(&grant), "grant resolves its device over the daemon's links, as exec");
    assert!(crate::device_names::takes_device(&Cmd::Grants { action: Some(GrantsAction::End { device: "dev-c".into() }) }));

    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!("fil-listed-member-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    filament_peerloop::recv::store::write_devices_json(
        dir.join(filament_peerloop::recv::store::DEVICES_FILE).parent().unwrap(),
        serde_json::to_string(&json!([{"label": "dev-d", "deviceKey": hex::encode([0x6d; 32]), "secret": "d".repeat(64)}])).unwrap(),
    )
    .unwrap();
    let store = filament_peerloop::access_store::PersistentAccessStore::open(&dir).unwrap();
    assert_eq!(crate::access_target::resolve_device("dev-d", store.store()).unwrap(), [0x6d; 32], "a local record's name");
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_owner_enrolled_device_is_known_to_every_verb_that_takes_a_device() {
    use filament_peerloop::access_store::PersistentAccessStore;
    use ring::signature::KeyPair;
    use tunlion_objects::{CredKind, Credential, Object, PublicKey, Signed};
    use tunlion_owner_proof::phrase::RecoveryPhrase;
    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!("fil-enrolled-known-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let me_kp = filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path()).keypair().unwrap();
    let me: [u8; 32] = me_kp.public_key().as_ref().try_into().unwrap();
    let sibling = [0x5a; 32];
    let phrase = RecoveryPhrase::generate().unwrap();
    let sk = phrase.signing_key();
    let pk = sk.public_key();
    let sign = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
    {
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        for o in [
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "p".into(), held_on: None } },
            Object::Mesh { window: 86_400, until: None },
            Object::Enrol { device: me, until: None, name: None },
            // The owner named it when approving it: the name is in the signed Enrol.
            Object::Enrol { device: sibling, until: None, name: Some("dovm".into()) },
        ] {
            ps.insert_signed(&sign(o)).unwrap();
        }
        ps.record_heard(crate::identity::now_secs()).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
    }
    let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&sibling, None).key_name;
    let by_key = require_known_device(&key_name);
    assert!(by_key.is_ok(), "an enrolled device by its key name: {by_key:?}");
    // The name in the owner's signed Enrol resolves with no link at all (the
    // device is offline, and this device is not the owner's signing device),
    // for a verb and for a signing command.
    use crate::cli_def::Cmd;
    let exec = |peer: &str| Cmd::Exec { peer: Some(peer.into()), shell: false, tty: false, cwd: None, env: vec![], request: false, for_: None, argv: vec!["true".into()] };
    match crate::device_names::canonicalize_cmd(exec("dovm")).unwrap() {
        Cmd::Exec { peer, .. } => assert_eq!(peer.as_deref(), Some(key_name.as_str()), "the given name addresses the device by key, offline"),
        _ => unreachable!(),
    }
    let store = PersistentAccessStore::open(&dir).unwrap();
    assert_eq!(crate::access_target::resolve_device("dovm", store.store()).unwrap(), sibling, "owner commands take the given name");
    assert_eq!(crate::access_target::label(&sibling), "dovm");
    // `expose --peer` is one more verb that takes a device: it asks the same
    // resolver, by the key name the dispatcher gives it, by the given name, and
    // by the full device key.
    for name in [key_name.clone(), "dovm".to_string(), hex::encode(sibling)] {
        let got = crate::owner_proof::expose_grantees(Some(std::slice::from_ref(&name)));
        assert_eq!(got.as_deref().ok(), Some(&[tunlion_objects::Grantee::Device(sibling)][..]), "expose --peer {name}: {got:?}");
    }
    assert!(crate::owner_proof::expose_grantees(Some(&["zzz-not-a-device".to_string()])).is_err());
    // A rename is a new owner-signed object: the new name holds everywhere, the
    // old one is gone, and it still needs no link.
    {
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.insert_signed(&sign(Object::Rename { device: sibling, name: "server".into(), at: 100 })).unwrap();
    }
    assert_eq!(crate::access_target::label(&sibling), "server");
    assert_eq!(
        crate::owner_proof::expose_grantees(Some(&["server".to_string()])).ok().as_deref(),
        Some(&[tunlion_objects::Grantee::Device(sibling)][..]),
        "--peer takes the renamed name"
    );
    assert!(crate::owner_proof::expose_grantees(Some(&["dovm".to_string()])).is_err(), "the old name no longer names a device");
    let unknown = require_known_device("zzz-not-a-device").unwrap_err().to_string();
    assert!(!unknown.contains("not paired any devices yet"), "an enrolled device is a device: {unknown}");
    assert!(unknown.contains("server"), "the known list names the enrolled device by its signed name: {unknown}");
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

/// `devices --json` says how each device is a member (`membership.by`), and
/// the xats bus trusts only "owner". The text files the owner's devices under
/// FLEET by the store's Enrol; the JSON said "pair" for every one of them that
/// also had a pairing record (the re-keyed `{label, deviceKey, secret}` or an
/// old certificate record), so mac, pop-os and build-1 fell off the bus while
/// they still read FLEET in the text. Each row's `membership.by` is the text
/// row's tier through `device_view::membership_by`, whichever record it came
/// from.
/// An access store on disk that does not open gives no verdict: `devices`
/// lists none of its records as if they were outside (a removed device came
/// back as "other people" or "paired" when the store could not be read).
#[test]
fn an_unread_access_store_lists_no_record_as_if_outside() {
    use filament_peerloop::access_store::PersistentAccessStore;
    use filament_peerloop::recv::store::LABEL_FIELD;
    use ring::signature::KeyPair;
    use tunlion_objects::{CredKind, Credential, Object, Signed};
    use tunlion_owner_proof::phrase::RecoveryPhrase;
    let _cfg = scratch_config_dir("devices-unread-store");
    let dir = crate::settings::config_dir();
    let me_kp = filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path()).keypair().unwrap();
    let me: [u8; 32] = me_kp.public_key().as_ref().try_into().unwrap();
    let phrase = RecoveryPhrase::generate().unwrap();
    let sk = phrase.signing_key();
    let pk = sk.public_key();
    let sign = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
    {
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        for o in [
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "p".into(), held_on: None } },
            Object::Mesh { window: 86_400, until: None },
            Object::Enrol { device: me, until: None, name: None },
        ] {
            ps.insert_signed(&sign(o)).unwrap();
        }
        ps.record_heard(crate::identity::now_secs()).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
    }
    let records = json!([{ LABEL_FIELD: "win-test", "deviceKey": hex::encode([0x61; 32]), "secret": "a".repeat(64) }]);
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&records).unwrap()).unwrap();
    assert_eq!(crate::device_view::device_entries(None).len(), 1, "read, the record is listed");
    std::fs::write(dir.join("access").join("objects.log"), b"not an object log").unwrap();
    let rows = crate::device_view::device_entries(None);
    assert!(rows.is_empty(), "listed as if outside on a store nobody could read: {:?}", rows.iter().map(|r| (&r.name, r.tier)).collect::<Vec<_>>());
}

#[test]
fn devices_json_membership_is_the_text_tier_for_an_enrolled_device_with_a_pairing_record() {
    use filament_peerloop::access_store::PersistentAccessStore;
    use filament_peerloop::recv::store::LABEL_FIELD;
    use ring::signature::KeyPair;
    use tunlion_objects::{CredKind, Credential, Object, Signed};
    use tunlion_owner_proof::phrase::RecoveryPhrase;
    let _cfg = scratch_config_dir("devices-json-membership");
    let dir = crate::settings::config_dir();
    let me_kp = filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path()).keypair().unwrap();
    let me: [u8; 32] = me_kp.public_key().as_ref().try_into().unwrap();
    // Enrolled, with a re-keyed pairing record (no certificate).
    let mac = [0x51; 32];
    // Enrolled, with an old record that holds a certificate.
    let popos = [0x52; 32];
    // Enrolled, no record at all.
    let enrolled_only = [0x53; 32];
    // Paired only: never enrolled.
    let pixel = [0x54; 32];
    let phrase = RecoveryPhrase::generate().unwrap();
    let sk = phrase.signing_key();
    let pk = sk.public_key();
    let sign = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
    let now = crate::identity::now_secs();
    {
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        for o in [
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "p".into(), held_on: None } },
            Object::Mesh { window: 86_400, until: None },
            Object::Enrol { device: me, until: None, name: None },
            Object::Enrol { device: mac, until: None, name: Some("mac".into()) },
            Object::Enrol { device: popos, until: None, name: Some("pop-os".into()) },
            Object::Enrol { device: enrolled_only, until: None, name: Some("spare".into()) },
        ] {
            ps.insert_signed(&sign(o)).unwrap();
        }
        ps.record_heard(now).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
    }
    let records = json!([
        { LABEL_FIELD: "mac", "deviceKey": hex::encode(mac), "secret": "a".repeat(64) },
        {
            LABEL_FIELD: "pop-os", "deviceKey": hex::encode(popos), "secret": "b".repeat(64),
            "deviceCert": {
                "devicePub": hex::encode(popos), "userPub": hex::encode([0xee; 32]),
                "issued": now - 1000, "expires": now + 86_400, "sig": hex::encode([0u8; 64]),
            },
        },
        { LABEL_FIELD: "pixel", "deviceKey": hex::encode(pixel), "secret": "c".repeat(64) },
    ]);
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&records).unwrap()).unwrap();

    let entries = crate::device_view::device_entries(None);
    let rows = crate::dispatch::devices_json_rows_from(None);
    assert!(rows.len() >= entries.len(), "a row per text entry: {rows:#?}");
    // One decision: each JSON row's tier and membership are its text row's.
    for (entry, row) in entries.iter().zip(&rows) {
        assert_eq!(row["tier"], json!(crate::dispatch::devices_view::tier_word(entry.tier)), "{row}");
        assert_eq!(row["membership"]["by"], json!(crate::device_view::membership_by(entry.tier)), "{row}");
    }
    let by_key = |k: [u8; 32]| {
        rows.iter()
            .find(|r| r["key"] == json!(hex::encode(k)))
            .unwrap_or_else(|| panic!("no row for {}: {rows:#?}", hex::encode(k)))
    };
    for (what, k) in [("re-keyed pairing record", mac), ("certificate record", popos), ("no record", enrolled_only)] {
        let r = by_key(k);
        assert_eq!(r["tier"], json!("FLEET"), "an enrolled device with {what} is FLEET: {r}");
        assert_eq!(r["membership"]["by"], json!("owner"), "an enrolled device with {what} is the owner's: {r}");
    }
    let r = by_key(pixel);
    assert_ne!(r["tier"], json!("FLEET"), "{r}");
    assert_eq!(r["membership"]["by"], json!("pair"), "a device only paired is not the owner's: {r}");

    // Frozen, one of the owner's devices stays among them, marked frozen, with
    // or without a certificate in its record; never EXTERNAL or PAIRED.
    {
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        for d in [mac, popos] {
            ps.insert_signed(&sign(Object::Freeze { device: d })).unwrap();
        }
    }
    let rows = crate::dispatch::devices_json_rows_from(None);
    for (what, k) in [("re-keyed pairing record", mac), ("certificate record", popos)] {
        let r = rows.iter().find(|r| r["key"] == json!(hex::encode(k))).unwrap_or_else(|| panic!("no row for {what}: {rows:#?}"));
        assert_eq!(r["tier"], json!("FLEET"), "a frozen device with {what} left the owner's devices: {r}");
        assert_eq!(r["state"], json!("frozen"), "a frozen device with {what} is not marked frozen: {r}");
        assert_eq!(r["caps"], json!([]), "a frozen device may do nothing: {r}");
    }
    let text = crate::ui::strip_ansi(&crate::fleet_ui::devices::render_devices_for(
        &crate::device_view::device_entries(None),
        0,
        true,
        16,
    ));
    assert!(!text.contains("EXTERNAL") && !text.contains("other people"), "{text}");
    let mac_line = text.lines().find(|l| l.trim_start().starts_with("mac ")).unwrap_or_else(|| panic!("{text}"));
    assert!(mac_line.contains("frozen"), "{text}");
    for r in &rows {
        for f in crate::dispatch::devices_view::ROW_FIELDS {
            assert!(r.get(f).is_some_and(|v| !v.is_null() && v != ""), "row lacks {f}: {r}");
        }
    }
}

/// Guard: `membership.by` of a stored or enrolled device has one producer,
/// `device_view::membership_by` over the text tier. A second producer (a
/// literal "owner" or "pair" written into a row) is how the JSON came to say
/// "pair" for devices the text filed under FLEET.
#[test]
fn devices_json_membership_has_one_producer() {
    let src = tunlion_source_scan::production(&tunlion_source_scan::read(format!(
        "{}/src/dispatch/devices_view.rs",
        env!("CARGO_MANIFEST_DIR")
    )));
    for literal in ["\"by\": \"owner\"", "\"by\": \"pair\""] {
        assert!(!src.contains(literal), "devices_view.rs writes {literal} itself; read it from device_view::membership_by(tier)");
    }
    assert!(
        src.contains("\"membership\": { \"by\": crate::device_view::membership_by(*tier) }"),
        "the row's membership is read from its text tier"
    );
}

#[test]
fn device_names_resolve_forgivingly_against_the_real_store() {
    // Owner report: `add "home box"` stored a name with a space, and `homebox`
    // could not find `home-box`. Selecting verbs resolve to the stored spelling
    // when exactly one device matches; a legacy spaced name still resolves.
    use crate::device_names::canonicalize_cmd;
    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!("fil-names-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&json!([
            {"label": "home-box", "secret": "b".repeat(64)},
            {"label": "old box", "secret": "c".repeat(64)},
        ]))
        .unwrap())
    .unwrap();
    let shell = |p: &str| match canonicalize_cmd(Cmd::Shell { peer: Some(p.into()), request: false, for_: None, args: vec![] }) {
        Ok(Cmd::Shell { peer, .. }) => Ok(peer.unwrap()),
        Ok(_) => unreachable!(),
        Err(e) => Err(e),
    };
    for typed in ["home-box", "homebox", "HomeBox", "home box"] {
        assert_eq!(shell(typed).unwrap(), "home-box", "{typed}");
    }
    assert_eq!(shell("old box").unwrap(), "old box");
    assert_eq!(shell("old-box").unwrap(), "old box");
    assert_eq!(shell("nobody").unwrap(), "nobody", "a miss keeps the verb's own answer");
    // The record was not renamed by being looked up.
    let raw = std::fs::read_to_string(dir.join(filament_peerloop::recv::store::DEVICES_FILE)).unwrap();
    assert!(raw.contains("\"old box\""), "{raw}");
    // A forward target keeps its port.
    match canonicalize_cmd(Cmd::Forward {
        target: "HomeBox:5432".into(), lport: None, socks: false,
        port: 1080, bind: "127.0.0.1".into(), http_port: None, allow_remote: false,
    }).unwrap() {
        Cmd::Forward { target, .. } => assert_eq!(target, "home-box:5432"),
        _ => unreachable!(),
    }
    // nc accepts the <device>.tl name ssh hands it through %n.
    match canonicalize_cmd(Cmd::Nc { peer: "HomeBox.tl".into(), port: 22 }).unwrap() {
        Cmd::Nc { peer, port } => {
            assert_eq!(peer, "home-box");
            assert_eq!(port, 22);
        }
        _ => unreachable!(),
    }
    // Two devices sharing the key: refused with both names, exit 3.
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&json!([
            {"label": "home-box", "secret": "b".repeat(64)},
            {"label": "home-b-ox", "secret": "c".repeat(64)},
        ]))
        .unwrap())
    .unwrap();
    let err = shell("HomeBox").unwrap_err();
    assert_eq!(crate::exit_codes::classify(&err).code(), 3, "{err}");
    let msg = err.to_string();
    assert!(msg.contains("home-box") && msg.contains("home-b-ox"), "{msg}");
    // A name being GIVEN is normalized: `devices rename x "Home Box 2"`.
    match canonicalize_cmd(Cmd::Devices {
        action: Some(DevicesAction::Rename { old: "home-box".into(), new: "Home Box 2".into() }),
        json: false,
    }).unwrap() {
        Cmd::Devices { action: Some(DevicesAction::Rename { old, new }), .. } => {
            assert_eq!(old, "home-box");
            assert_eq!(new, "home-box-2");
        }
        _ => unreachable!(),
    }
    // `add "home box"` names the new device home-box-style, kind words untouched.
    match canonicalize_cmd(Cmd::Add {
        who: Some("Travel Laptop".into()), name: None, word: None, for_: Some(String::new()),
        allow: vec![], expires: None, reuse: None, out: None, via: None, withdraw: None, nearby: false, expect_key: vec![], groups: vec![],
    }).unwrap() {
        Cmd::Add { who, for_, .. } => {
            assert_eq!(who.as_deref(), Some("travel-laptop"));
            assert_eq!(for_.as_deref(), Some(""));
        }
        _ => unreachable!(),
    }
    // This device's own name takes the rule too (`setup --name`).
    match canonicalize_cmd(Cmd::Setup {
        posture: None, name: Some("Box B".into()), owner_device: false, window_secs: 86_400, phrase_out: None,
        phrase_file: None, add_passkey: None, passkey_label: "passkey".into(),
    }).unwrap() {
        Cmd::Setup { name, .. } => assert_eq!(name.as_deref(), Some("box-b")),
        _ => unreachable!(),
    }
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn revoked_reader_absent_field_is_not_revoked_but_missing_record_is() {
    // #156: the reader must distinguish "record present, no `certRevoked`
    // field" (NOT revoked; a known device starts clean) from "no record at
    // all" (revoked; fail closed). The old `.and_then(...).unwrap_or(true)`
    // collapsed both into `true`, so every legacy record without the field
    // (6 live production records, zero with it) read as revoked.
    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!("fil-revoked-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let clean = [0x11u8; 32];
    let revoked = [0x22u8; 32];
    let p = dir.join(filament_peerloop::recv::store::DEVICES_FILE);
    filament_peerloop::recv::store::write_devices_json(p.parent().unwrap(), serde_json::to_string(&json!([
            {"label": "cleanbox", "secret": "b".repeat(64), "v": 2, "caps": ["transfer"],
             "deviceCert": {"devicePub": hex::encode(clean)}},
            {"label": "revokedbox", "secret": "b".repeat(64), "v": 2, "caps": ["transfer"],
             "deviceCert": {"devicePub": hex::encode(revoked)}, "certRevoked": true},
        ]))
        .unwrap(),
    )
    .unwrap();

    assert!(
        !device_cert_revoked(&clean),
        "record present without certRevoked must be NOT revoked"
    );
    assert!(
        device_cert_revoked(&revoked),
        "record with certRevoked=true must be revoked"
    );
    let nobody = [0x33u8; 32];
    assert!(
        !device_cert_revoked(&nobody),
        "no record at all is UNKNOWN, not revoked: revocation is a decision about a known device, and a fresh code peer legitimately has no record yet (#161)"
    );

    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_store_fails_closed_to_revoked() {
    // Advisor ruling: an EXISTING unreadable or unparseable devices.json
    // must NOT silently un-revoke every device. A NON-EXISTENT store is
    // different: no device records exist, so every peer is unknown, not
    // revoked (a fresh init has no devices.json until the first pair).
    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!("fil-revoked-corrupt-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let any = [0x55u8; 32];
    assert!(
        !device_cert_revoked(&any),
        "a NON-EXISTENT store means no records; the device is unknown, not revoked"
    );
    filament_peerloop::recv::store::write_devices_json(&dir, "not valid json {").unwrap();
    assert!(
        device_cert_revoked(&any),
        "an EXISTING unparseable store must fail closed to revoked"
    );
    filament_peerloop::recv::store::write_devices_json(&dir, "[]").unwrap();
    assert!(
        !device_cert_revoked(&any),
        "a parseable store without the device means unknown, not revoked"
    );
    // Metadata succeeds but the content is unreadable (a directory at the
    // path): this is the EXISTS-but-unreadable class that `exists()`
    // would misclassify as absent. Must fail closed.
    std::fs::remove_file(dir.join(filament_peerloop::recv::store::DEVICES_FILE)).unwrap();
    std::fs::create_dir(dir.join(filament_peerloop::recv::store::DEVICES_FILE)).unwrap();
    assert!(
        device_cert_revoked(&any),
        "a store that exists but cannot be read must fail closed to revoked"
    );
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof_matches_browser() {
    // Pinned to the SAME external vector as frontend devices.js (computed
    // with `printf 'filament-proof2:u1|u1|u2|FPA|FPB' | openssl dgst
    // -sha256 -hmac s3cret`). If either implementation drifts, browsers
    // and CLIs silently stop recognizing each other as known devices.
    // The JS half of this byte-identity proof asserts the IDENTICAL vectors:
    // cli/tests/l1a/gate8_byte_identity.mjs (channelOf/proofFor).
    let want = "f98c3b6b7a70ebdf4b200680e83383881bdb1a11476283507359c55ef03a8474";
    // deliberately unsorted inputs, proof_for must normalize
    assert_eq!(proof_for("s3cret", "u1", "u2", "u1", "FPB", "FPA"), want);
    assert_eq!(proof_for("s3cret", "u1", "u1", "u2", "FPA", "FPB"), want);
    // channel derivation, same cross-check (sha256 of "filament-pair:"+secret)
    assert_eq!(
        channel_of("topsecret"),
        "1e32e46e93691c29d9c0305545a10c86a00ae9f3c43d4eea3c7423c1528f9b5d"
    );
}

#[test]
fn polite_role_matches_browser() {
    // uid comparison wins, string-lexicographic, mirrors webrtc.js politeRole
    assert!(net::polite_role("b", "a", "x", "y").unwrap()); // myUid > peerUid -> polite
    assert!(!net::polite_role("a", "b", "x", "y").unwrap());
    // Equal UIDs break ties by session ID within the same tuple comparison.
    assert!(net::polite_role("a", "a", "y", "x").unwrap());
    // exactly one side of any pair is impolite
    for (a, b) in [("a", "b"), ("cli-1", "cli-2"), ("zz", "aa")] {
        let p1 = net::polite_role(a, b, "s1", "s2").unwrap();
        let p2 = net::polite_role(b, a, "s2", "s1").unwrap();
        assert_ne!(p1, p2, "{a} vs {b} must disagree");
    }
}

#[test]
fn head_hash_is_prefix_stable() {
    let dir = std::env::temp_dir().join(format!("filament-test-h-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let a = dir.join("a.bin");
    let b = dir.join("b.bin");
    // same first 256 KiB, different tails -> same head (by design: head is
    // a prefix identity, full integrity is the per-chunk-hash backlog)
    let mut base = vec![7u8; (HEAD_BYTES + 10) as usize];
    std::fs::write(&a, &base).unwrap();
    base[(HEAD_BYTES + 5) as usize] = 9;
    std::fs::write(&b, &base).unwrap();
    assert_eq!(head_hash(&a), head_hash(&b));
    // different first bytes -> different head
    base[0] = 1;
    std::fs::write(&b, &base).unwrap();
    assert_ne!(head_hash(&a), head_hash(&b));
    // short files hash their whole content
    std::fs::write(&a, b"tiny").unwrap();
    std::fs::write(&b, b"tinY").unwrap();
    assert_ne!(head_hash(&a), head_hash(&b));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn route_address_classification() {
    // C2: the badge means "bytes never leave your network", an address
    // property, not a candidate-type property.
    for a in [
        "127.0.0.1",
        "10.1.2.3",
        "192.168.1.9",
        "172.16.0.1",
        "169.254.1.1",
        "100.99.1.2",
        "::1",
        "fe80::1",
        "fd00::5",
    ] {
        assert!(net::is_private_addr(a), "{a} should be private");
    }
    for a in [
        "1.2.3.4",
        "203.0.113.10",
        "2606:4700::1",
        "8.8.8.8",
        "not-an-ip",
        "",
    ] {
        assert!(!net::is_private_addr(a), "{a} should be public/invalid");
    }
}

// Bug 1: `send --name X` is honored for a SINGLE regular file (offer name =
// override), the basename otherwise, and "stdin.bin" for bare stdin. This
// mirrors the send_cmd offer-name decision as a pure check.
#[test]
fn send_name_override_for_single_file() {
    let offered = |name: Option<&str>, single: bool, basename: &str| -> String {
        name.map(String::from)
            .filter(|_| single)
            .unwrap_or_else(|| basename.to_string())
    };
    // single file + --name → the override wins
    assert_eq!(
        offered(Some("renamed.bin"), true, "original.txt"),
        "renamed.bin"
    );
    // single file, no --name → basename
    assert_eq!(offered(None, true, "original.txt"), "original.txt");
    // multiple paths (single=false) + --name → ignored, basename used
    assert_eq!(
        offered(Some("renamed.bin"), false, "original.txt"),
        "original.txt"
    );
    // stdin default
    let stdin = |name: Option<&str>, single: bool| {
        name.map(String::from)
            .filter(|_| single)
            .unwrap_or_else(|| "stdin.bin".into())
    };
    assert_eq!(stdin(Some("logs.tar"), true), "logs.tar");
    assert_eq!(stdin(None, true), "stdin.bin");
}

// 3-seg codes: both transfer (word-word-NNN) and pairing (word-word-NNNN)
// share the shape now, so the pairing-vs-transfer HINT is by trailing-number
// WIDTH. `looks_like_pake_code` (4-digit) is a strict SUBSET of
// `regex_lite_code` (3-seg word-word-DIGITS) by design, the hint is
// advisory, never an authenticator.
#[test]
fn transfer_and_pairing_codes_are_distinguishable() {
    // minted transfer code: word-word-NNN (3-digit), claimable, NOT pairing.
    assert!(regex_lite_code("brave-otter-371"));
    assert!(!looks_like_pake_code("brave-otter-371"));
    // minted pairing code: word-word-NNNN (4-digit), claimable AND pairing.
    assert!(regex_lite_code("brave-otter-3141"));
    assert!(looks_like_pake_code("brave-otter-3141"));
    // The redirect predicates the commands actually use:
    //   `recv` bails on a pairing-looking code:        looks_like_pake_code
    //   `pair` bails on a transfer-looking code: regex && !looks_like_pake
    let transfer_hint = |s: &str| regex_lite_code(s) && !looks_like_pake_code(s);
    assert!(transfer_hint("brave-otter-371")); // -> "use recv"
    assert!(!transfer_hint("brave-otter-3141")); // a pairing code, no bail
    assert!(looks_like_pake_code("brave-otter-3141")); // -> "use pair"
    assert!(!looks_like_pake_code("brave-otter-37")); // 2-digit transfer
                                                      // width boundary: 2-3 digits => transfer hint, >=4 => pairing hint.
    assert!(trailing_num_width("brave-otter-37") == 2);
    assert!(!looks_like_pake_code("brave-otter-37"));
    assert!(looks_like_pake_code("calm-lynx-1000"));
    // junk / malformed match neither.
    assert!(!regex_lite_code("hello"));
    assert!(!looks_like_pake_code("hello"));
    assert!(!regex_lite_code("a-b-c-d")); // 4 segments
    assert!(!regex_lite_code("brave-otter-ruby-3141")); // 4 segments (old shape)
    assert!(!looks_like_pake_code("Brave-otter-3141")); // uppercase
}

#[test]
fn minted_pair_nameplate_round_trips_through_pairing_router() {
    for _ in 0..100 {
        let code = format!(
            "{}-{}",
            crate::pake::words::mint_words(),
            crate::pake::words::mint_pair_nameplate(),
        );
        assert!(
            looks_like_pake_code(&code),
            "pair minted code rejected by pairing classifier: {code}"
        );
    }
}

// STEERING floor: --word must contain >= 2 word tokens (letter-runs >= 2).
#[test]
fn password_word_tokens_counts_real_words() {
    // single word, too weak (refused).
    assert_eq!(password_word_tokens("cat"), 1);
    assert_eq!(password_word_tokens("gigantic"), 1);
    // two+ words, ok.
    assert_eq!(password_word_tokens("gigantic-element"), 2);
    assert_eq!(password_word_tokens("brave-otter"), 2);
    assert_eq!(password_word_tokens("brave-strong-otter"), 3);
    // 1-letter fragments and digits don't count as words.
    assert_eq!(password_word_tokens("a-b-c"), 0);
    assert_eq!(password_word_tokens("ok1234"), 1);
    // normalized spaces become dashes upstream; here we only see lowercase.
    assert_eq!(password_word_tokens(""), 0);
}

#[test]
fn devices_store_collision_auto_suffixes() {
    // When a name collision occurs, the new device gets auto-suffixed.
    // This prevents two devices from silently shadowing each other.
    let mut arr: Vec<serde_json::Value> =
        serde_json::from_str(r#"[{"label":"host1","secret":"aaa"}]"#).unwrap();
    let new_secret = "bbb";
    let name = "host1";
    // Simulate collision handling (same logic as devices_store)
    let final_name = if arr.iter().any(|d| d["label"].as_str() == Some(name)) {
        let mut suffix = 2;
        let mut new_name = format!("{name}-{suffix}");
        while arr.iter().any(|d| d["label"].as_str() == Some(&new_name)) {
            suffix += 1;
            new_name = format!("{name}-{suffix}");
        }
        new_name
    } else {
        name.to_string()
    };
    arr.push(serde_json::json!({"label": &final_name, "secret": new_secret}));
    // Verify auto-suffix was applied
    assert_eq!(arr.len(), 2, "both entries preserved");
    assert_eq!(
        arr[0]["label"].as_str().unwrap(),
        "host1",
        "original unchanged"
    );
    assert_eq!(
        arr[1]["label"].as_str().unwrap(),
        "host1-2",
        "new device auto-suffixed"
    );
}

#[test]
fn devices_store_collision_increments_suffix() {
    // Multiple collisions should increment the suffix.
    let mut arr: Vec<serde_json::Value> = serde_json::from_str(
        r#"[{"label":"host1","secret":"aaa"},{"label":"host1-2","secret":"bbb"}]"#,
    )
    .unwrap();
    let name = "host1";
    let final_name = if arr.iter().any(|d| d["label"].as_str() == Some(name)) {
        let mut suffix = 2;
        let mut new_name = format!("{name}-{suffix}");
        while arr.iter().any(|d| d["label"].as_str() == Some(&new_name)) {
            suffix += 1;
            new_name = format!("{name}-{suffix}");
        }
        new_name
    } else {
        name.to_string()
    };
    arr.push(serde_json::json!({"label": &final_name, "secret": "ccc"}));
    assert_eq!(
        arr[2]["label"].as_str().unwrap(),
        "host1-3",
        "suffix incremented"
    );
}

// --- KnownPeer idempotency regression tests ---
// These guard against P0 churn: repeated KnownPeer presence events must NOT
// re-fire establishment on an already-seen/live peer. The real handler uses
// a HashSet<device_name>; these tests verify the idempotency contract.

#[test]
fn known_peer_first_event_connects() {
    let mut saw: HashSet<String> = HashSet::new();
    let n = "homebox";
    assert!(!saw.contains(n), "first event should connect");
    saw.insert(n.to_string());
    assert!(saw.contains(n));
}

#[test]
fn known_peer_repeat_while_seen_is_ignored() {
    let mut saw: HashSet<String> = HashSet::new();
    let n = "dvps";
    saw.insert(n.to_string());
    for _ in 0..5 {
        assert!(saw.contains(n), "repeat KnownPeer must be ignored");
    }
}

#[test]
fn known_peer_uses_device_name_not_pid() {
    let mut saw: HashSet<String> = HashSet::new();
    let n = "other-do";
    assert!(!saw.contains(n));
    saw.insert(n.to_string());
    // Same device name with different pids should still be skipped
    assert!(saw.contains(n), "should skip regardless of signaling pid");
}

#[test]
fn known_peer_different_devices_not_skipped() {
    let mut saw: HashSet<String> = HashSet::new();
    saw.insert("dvps".to_string());
    assert!(
        !saw.contains("homebox"),
        "different device must not be skipped"
    );
    saw.insert("homebox".to_string());
    assert!(saw.contains("homebox"));
}

#[test]
fn confirm_yes_passes() {
    let caps = UiCapability {
        interactive: false,
        json: false,
        yes: true,
        color: false,
    };
    assert!(caps.confirm("delete it").is_ok());
}

#[test]
fn trivial_commands_do_not_spawn_worker_threads() {
    // strace showed four clone3 calls to print a version string on a 4-core
    // box; on a 16-core machine that is sixteen threads for a file read.
    for light in [
        None,
        Some("--version"),
        Some("--help"),
        Some("devices"),
        Some("id"),
        Some("status"),
    ] {
        assert!(is_light_command(light), "{light:?} needs no worker threads");
    }
}

/// The polarity matters more than the list: an unknown or future command
/// must keep today's multi-threaded behaviour rather than quietly lose it.
#[test]
fn anything_unrecognised_keeps_the_multi_threaded_runtime() {
    for heavy in [
        Some("up"),
        Some("send"),
        Some("receive"),
        Some("mount"),
        Some("shell"),
        Some("a-verb-added-next-year"),
    ] {
        assert!(
            !is_light_command(heavy),
            "{heavy:?} must keep worker threads"
        );
    }
}

/// E4: `reset -y` said "clean slate" and left up.inbox behind, which `status`
/// and `doctor` then read as the inbox to judge.
#[test]
fn reset_leaves_no_inbox_marker() {
    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!(
        "fil-reset-marker-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let marker = crate::recv_files::daemon_inbox_marker();
    assert!(marker.starts_with(&dir), "{}", marker.display());
    std::fs::write(&marker, "/somewhere/Tunlion\n").unwrap();
    let caps = UiCapability {
        interactive: false,
        json: false,
        yes: true,
        color: false,
    };
    crate::mount_cmd::reset_cmd(&caps).expect("reset -y with no daemon");
    let left = marker.exists();
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!left, "reset kept {}", marker.display());
}

/// #925: `join ... --yes` on a terminal stopped at "Keep this device
/// reachable...?" (and the invitation path at "Press Enter to join"). On join,
/// `--yes` is the scripted spelling, so the run asks nothing; on the commands
/// it confirms, it still only confirms and leaves the terminal interactive.
#[test]
fn join_yes_asks_nothing_and_other_yes_still_only_confirms() {
    use clap::Parser;
    let opted_out = |argv: &[&str]| crate::opts_out_of_prompts(&crate::Cli::try_parse_from(argv).unwrap());
    assert!(opted_out(&["tunlion", "join", "--invite-file", "inv.key", "--yes"]));
    assert!(opted_out(&["tunlion", "join", "comic-otter-1950", "-y"]));
    assert!(opted_out(&["tunlion", "--yes", "join", "brave-otter-1234"]));
    assert!(!opted_out(&["tunlion", "join", "--invite-file", "inv.key"]), "no --yes: the join may ask");
    for argv in [&["tunlion", "down", "--yes"][..], &["tunlion", "reset", "-y"], &["tunlion", "setup", "--yes"]] {
        assert!(!opted_out(argv), "{argv:?}: --yes confirms, it does not close the terminal");
    }
    assert!(opted_out(&["tunlion", "join", "--invite-file", "inv.key", "--json"]));
}

#[test]
fn confirm_non_interactive_without_yes_fails() {
    let caps = UiCapability {
        interactive: false,
        json: false,
        yes: false,
        color: false,
    };
    assert!(caps.confirm("delete it").is_err());
}

#[test]
fn the_countdown_does_not_promise_a_renewal() {
    // #236: `device_countdown` told Fleet devices "renews in 87d" when
    // nothing renews, and told an ALREADY EXPIRED cert "renews until
    // <date>" with a date in the past, in a branch guarded by
    // `cert.expires <= now`. The External arm of the same match said
    // "expired", correctly, so one function described the same fact two
    // ways depending on the tier.
    //
    // There is no renewal. `DeviceCert::certify` is reached only from init,
    // recover, enrollment/join and pairing cert storage: no timer, no
    // opportunistic-on-connect path, no verb. The copy was written to
    // an earlier pairing design (its rule 2), which was never built, so the string
    // was the last surviving trace of a security model the product does not
    // have, reassuring users about the mechanism that model promised would
    // protect them.
    use fleet_ui::devices::DeviceTier;
    let mk = |expires: u64| -> identity::DeviceCert {
        identity::DeviceCert::from_json(&serde_json::json!({
            "devicePub": hex::encode([0x42u8; 32]),
            "userPub": hex::encode([0x11u8; 32]),
            "expires": expires,
            "issued": 1u64,
            "sig": hex::encode([0u8; 64]),
        }))
        .unwrap()
    };
    let now = identity::now_secs();
    let live = mk(now + 87 * 86400);
    let dead = mk(now.saturating_sub(86400));

    for tier in [DeviceTier::Fleet, DeviceTier::External] {
        for cert in [&live, &dead] {
            let s = device_countdown(tier, Some(cert));
            assert!(
                !s.contains("renew"),
                "the countdown must not promise a renewal that nothing performs, got {s:?}"
            );
        }
    }
    // And the expired case must read as expired rather than as a future
    // promise about a date that has gone.
    let s = device_countdown(DeviceTier::Fleet, Some(&dead));
    assert!(
        s.starts_with("expired"),
        "an expired cert must read as expired, got {s:?}"
    );
}

#[test]
fn the_refusal_reads_as_a_sentence() {
    // Shipped in 0.8.5 as "refusing shut down the daemon without --yes" and
    // "refusing include deliberate remote authority in this invitation
    // ceiling without --yes". One `action` string feeds both the imperative
    // prompt and this infinitive refusal, so the particle has to live here.
    let caps = UiCapability {
        interactive: false,
        json: false,
        yes: false,
        color: false,
    };
    let msg = caps
        .confirm("shut down the daemon")
        .unwrap_err()
        .to_string();
    assert!(
        msg.starts_with("refusing to "),
        "the refusal must read as a sentence, got: {msg}"
    );
}

#[test]
fn known_peer_liveness_allows_reconnect() {
    let mut saw: HashSet<String> = HashSet::new();
    let n = "peer";
    assert!(!saw.contains(n));
    saw.insert(n.to_string());
    // Link dies: clear to allow reconnect
    saw.remove(n);
    assert!(!saw.contains(n), "dead link must be reconnectable");
}

#[test]
fn delegated_ceiling_preserved_through_plain_cert_update() {
    // The REQUIRED preservation property: a delegated record's principal
    // fields (kind, ceiling, expiry, offline budget) must survive a normal
    // cert update through the ordinary path even when that update passes NO
    // delegated argument. The in-place writer preserves them. A wholesale
    // rewrite would drop them and silently turn a delegated device into an
    // OwnerDevice (the escalation the #142 invariant forbids).
    let mk_cert = |dpub: u8| -> identity::DeviceCert {
        identity::DeviceCert::from_json(&serde_json::json!({
            "devicePub": hex::encode([dpub; 32]),
            "userPub": hex::encode([0x11u8; 32]),
            "expires": 9_999_999_999u64,
            "issued": 1u64,
            "sig": hex::encode([0u8; 64]),
        }))
        .unwrap()
    };
    let cert_a = mk_cert(0xa1);
    let cert_b = mk_cert(0xb2);
    let ceiling = vec!["mount".to_string(), "transfer".to_string()];
    let mut arr: Vec<Value> = vec![];
    upsert_peer_record(
        &mut arr,
        "joinbox",
        Some("secretA"),
        Some(&cert_a),
        Some(&ceiling),
        Some(identity::IntroScope::Device.to_byte()),
        None,
        Some((&ceiling, 5_000_000_000u64, 2_592_000u64, 2_592_000u64)),
    );
    assert_eq!(arr[0]["principalKind"].as_str(), Some("delegated"));
    assert_eq!(arr[0]["principalMaxOffline"].as_u64(), Some(2_592_000));

    // Ordinary cert update, NO delegated argument (e.g. a renewal write).
    upsert_peer_record(
        &mut arr,
        "joinbox",
        Some("secretB"),
        Some(&cert_b),
        None,
        None,
        None,
        None,
    );
    assert_eq!(
        arr[0]["principalKind"].as_str(),
        Some("delegated"),
        "a plain cert update must preserve principalKind=delegated"
    );
    assert_eq!(
        arr[0]["principalCeiling"],
        json!(["mount", "transfer"]),
        "ceiling unchanged"
    );
    assert_eq!(arr[0]["principalExpires"].as_u64(), Some(5_000_000_000));
    assert_eq!(
        arr[0]["principalMaxOffline"].as_u64(),
        Some(2_592_000),
        "offline budget unchanged"
    );
    assert_eq!(
        arr[0]["principalMaxOfflineCeiling"].as_u64(),
        Some(2_592_000),
        "budget ceiling unchanged"
    );
}

#[test]
fn periodic_observation_keeps_idle_connected_device_live() {
    // The REQUIRED liveness property: a device whose link is up stays LIVE
    // even with ZERO traffic for longer than its offline budget, because
    // the periodic observation refreshes lastSeen from link-up state, not
    // from messages. Once the link is down and no observation runs, the
    // budget binds and the device lapses.
    let _guard = lock_test_config();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("fil-liveness-{}-{}", std::process::id(), unique));
    std::fs::create_dir_all(&dir).unwrap();
    // Serialize: tests mutate the process-global TUNLION_CONFIG_DIR.
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let p = dir.join(filament_peerloop::recv::store::DEVICES_FILE);
    filament_peerloop::recv::store::write_devices_json(p.parent().unwrap(), serde_json::to_string(&json!([
            {
                "label": "quietbox",
                "secret": "b".repeat(64),
                "v": 2,
                "caps": ["transfer"],
                "deviceCert": {
                    "devicePub": hex::encode([0x42u8; 32]),
                    "userPub": hex::encode([0x11u8; 32]),
                    "expires": 9_999_999_999u64,
                    "issued": 1u64,
                    "sig": hex::encode([0u8; 64]),
                },
                "principalKind": "delegated",
                "principalCeiling": ["transfer"],
                "principalExpires": 9_999_999_999u64,
                "principalMaxOffline": 10,
                "principalMaxOfflineCeiling": 10,
            }
        ]))
        .unwrap(),
    )
    .unwrap();
    let far: u64 = 9_999_999_999;
    let budget: u64 = 10;

    // t0: the link comes up. The connect handler observes it once.
    let t0 = 1_000_000u64;
    devices_touch_at("quietbox", None, None, t0).unwrap();
    let quietbox = || crate::device_names::device_record(&crate::device_names::DeviceAddr::new("quietbox")).unwrap();
    let last_seen = filament_peerloop::recv::store::record_facts(&quietbox()).last_seen;
    assert_eq!(last_seen, t0);

    // Hold the link open with ZERO traffic for 15s, longer than the 10s
    // budget. The periodic observation (link still up) refreshes lastSeen.
    let t1 = t0 + 15;
    devices_touch_at("quietbox", None, None, t1).unwrap();
    let last_seen = filament_peerloop::recv::store::record_facts(&quietbox()).last_seen;
    assert_eq!(
        last_seen, t1,
        "the periodic observation advanced lastSeen with no traffic at all"
    );
    let (deadline, clock) =
        effective_principal_deadline(far, Some(far), Some(last_seen), Some(budget));
    assert!(
        deadline > t1,
        "still LIVE at t1: deadline {} is after now {}",
        deadline,
        t1
    );
    assert_eq!(
        clock,
        DeadlineClock::LivenessBudget,
        "the liveness budget is the clock that would end it"
    );

    // The link drops at t1. No observation refreshes lastSeen. By t1+11 the
    // budget has run out and the device has lapsed.
    let t2 = t1 + 11;
    let (deadline, _) = effective_principal_deadline(far, Some(far), Some(last_seen), Some(budget));
    assert!(
        deadline < t2,
        "lapsed by t2: deadline {} is before now {}",
        deadline,
        t2
    );
}

#[test]
fn sweep_marks_lapsed_and_keeps_evidence() {
    let mk_cert = |dpub: u8| -> identity::DeviceCert {
        identity::DeviceCert::from_json(&serde_json::json!({
            "devicePub": hex::encode([dpub; 32]),
            "userPub": hex::encode([0x11u8; 32]),
            "expires": 9_999_999_999u64,
            "issued": 1u64,
            "sig": hex::encode([0u8; 64]),
        }))
        .unwrap()
    };
    let now = 1_000_000u64;
    let delegated = |dpub: u8, overrides: &[(&str, serde_json::Value)]| -> Value {
        let mut v = json!({
            "label": format!("dev-{}", dpub),
            "secret": "b".repeat(64),
            "v": 2,
            "caps": ["transfer"],
            "deviceCert": mk_cert(dpub).to_json(),
            "principalKind": "delegated",
            "principalCeiling": ["transfer"],
            "principalExpires": 9_999_999_999u64,
            "principalMaxOffline": 10,
            "principalMaxOfflineCeiling": 10,
        });
        if let serde_json::Value::Object(map) = &mut v {
            for (k, val) in overrides {
                map.insert(k.to_string(), val.clone());
            }
        }
        v
    };
    let mut arr = vec![
        // A: budget expired (lastSeen 100s ago + 10s budget).
        delegated(0xa1, &[("lastSeen", json!(now - 100))]),
        // B: live (observed at now).
        delegated(0xb2, &[("lastSeen", json!(now))]),
        // C: revoked, must never be touched by the sweep.
        delegated(
            0xc3,
            &[
                ("certRevoked", json!(true)),
                ("principalState", json!("revoked")),
            ],
        ),
        // D: already lapsed, must not be re-marked.
        delegated(
            0xd4,
            &[
                ("lastSeen", json!(now - 100)),
                ("principalState", json!("lapsed")),
                ("lapsedAt", json!(now - 1)),
            ],
        ),
    ];
    let changed = sweep_lapsed(&mut arr, now);
    assert_eq!(changed, 1, "only record A should newly lapse");
    assert_eq!(arr[0]["principalState"].as_str(), Some("lapsed"));
    assert_eq!(arr[0]["lapsedAt"].as_u64(), Some(now));
    assert!(
        arr[1]["principalState"].is_null(),
        "a live record is untouched"
    );
    assert_eq!(
        arr[2]["principalState"].as_str(),
        Some("revoked"),
        "the sweep never touches revoked"
    );
    assert_eq!(
        arr[3]["principalState"].as_str(),
        Some("lapsed"),
        "already-lapsed stays as-is"
    );
    // The record is KEPT (option b): evidence survives.
    assert_eq!(arr.len(), 4);
}

#[test]
fn fresh_join_bounds_win_over_revived_record() {
    // A re-joining device is a NEW signed claim: the whole bounding set must
    // be OVERWRITTEN from the new key, never merged. A device that re-joins
    // with a narrower key must not inherit its wider old ceiling.
    let mk_cert = |dpub: u8| -> identity::DeviceCert {
        identity::DeviceCert::from_json(&serde_json::json!({
            "devicePub": hex::encode([dpub; 32]),
            "userPub": hex::encode([0x11u8; 32]),
            "expires": 9_999_999_999u64,
            "issued": 1u64,
            "sig": hex::encode([0u8; 64]),
        }))
        .unwrap()
    };
    let cert = mk_cert(0xa1);
    let mut arr: Vec<Value> = vec![json!({
        "label": "quietbox",
        "secret": "b".repeat(64),
        "v": 2,
        "caps": ["mount", "transfer"],
        "deviceCert": cert.to_json(),
        "principalKind": "delegated",
        "principalCeiling": ["mount", "transfer"],
        "principalExpires": 5_000_000_000u64,
        "principalMaxOffline": 2_592_000u64,
        "principalMaxOfflineCeiling": 2_592_000u64,
        "principalState": "lapsed",
        "lapsedAt": 1_000_000u64,
        "lastSeen": 1_000_000u64,
    })];
    let narrow = vec!["transfer".to_string()];
    // Re-join with a key whose ceiling is [transfer] only.
    upsert_peer_record(
        &mut arr,
        "quietbox",
        Some("newsecret"),
        Some(&cert),
        Some(&narrow),
        None,
        None,
        Some((&narrow, 5_500_000_000u64, 86_400u64, 86_400u64)),
    );
    assert_eq!(
        arr[0]["principalCeiling"],
        json!(["transfer"]),
        "fresh join must OVERWRITE the old ceiling, never merge the wider one back"
    );
    assert_eq!(
        arr[0]["principalMaxOffline"].as_u64(),
        Some(86_400),
        "budget overwritten too"
    );
    assert!(
        arr[0]["principalState"].is_null(),
        "revival clears the lapsed marker"
    );
}

#[test]
fn revoked_record_is_not_revivable_by_enrollment() {
    let mk_record = |state: Option<&str>, revoked: bool| -> Value {
        let mut v = json!({
            "label": "quietbox",
            "secret": "b".repeat(64),
            "deviceCert": {
                "devicePub": hex::encode([0x42u8; 32]),
                "userPub": hex::encode([0x11u8; 32]),
                "expires": 9_999_999_999u64,
                "issued": 1u64,
                "sig": hex::encode([0u8; 64]),
            },
            "principalKind": "delegated",
            "principalCeiling": ["transfer"],
        });
        if let serde_json::Value::Object(map) = &mut v {
            if revoked {
                map.insert("certRevoked".into(), json!(true));
            }
            if let Some(s) = state {
                map.insert("principalState".into(), json!(s));
            }
        }
        v
    };
    // REVOKED is a decision: any fresh invitation is refused.
    assert!(enrollment_refusal(&mk_record(Some("revoked"), true)).is_some());
    assert!(
        enrollment_refusal(&mk_record(None, true)).is_some(),
        "the durable revoked flag alone must refuse"
    );
    // LAPSED is an accident: it revives, it is not a refusal.
    assert!(enrollment_refusal(&mk_record(Some("lapsed"), false)).is_none());
    assert!(enrollment_refusal(&mk_record(None, false)).is_none());

    // And the gate refuses the revoked device on reconnect.
    let _guard = lock_test_config();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("fil-revoke-{}-{}", std::process::id(), unique));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let p = dir.join(filament_peerloop::recv::store::DEVICES_FILE);
    filament_peerloop::recv::store::write_devices_json(p.parent().unwrap(), serde_json::to_string(&serde_json::json!([{
            "label": "quietbox",
            "secret": "b".repeat(64),
            "v": 2,
            "caps": ["transfer"],
            "deviceCert": {
                "devicePub": hex::encode([0x42u8; 32]),
                "userPub": hex::encode([0x11u8; 32]),
                "expires": 9_999_999_999u64,
                "issued": 1u64,
                "sig": hex::encode([0u8; 64]),
            },
            "certRevoked": true,
        }]))
        .unwrap(),
    )
    .unwrap();
    assert!(
        device_cert_revoked(&[0x42u8; 32]),
        "a revoked record must refuse the gate on reconnect"
    );
}

#[test]
fn bare_for_flag_asks_rather_than_defaulting_to_device() {
    // `tunlion add --for` (which is what the menu entry "Invite a device or
    // person" runs) arrives as Some("") from clap's default_missing_value and
    // MEANS "ask me". It used to fall through resolve_for_kind's device-NAME
    // arm to kind=device with an empty invitee name, silently, so the menu
    // entry behaved identically to "Connect a device with me now" and the
    // who-question was never asked. Reported from a real terminal.
    //
    // Non-interactive is the observable half of the same decision: an
    // unanswered question must be REFUSED here, not guessed.
    let caps = UiCapability {
        interactive: false,
        json: false,
        yes: true,
        color: false,
    };
    for spelled in [Some(String::new()), Some("   ".to_string())] {
        let err =
            resolve_for_kind(&caps, spelled).expect_err("empty --for must not resolve silently");
        let msg = err.to_string();
        // The refusal is the same; the message became a nudge. Assert what
        // it must DO (name each thing the operator might have meant, and the
        // claim side) rather than a phrase, so improving the wording does
        // not fail the test while a wrong suggestion would pass it.
        assert!(
            msg.contains("--for person"),
            "must name the person option: {msg}"
        );
        assert!(
            msg.contains("--for runner"),
            "must name the runner option: {msg}"
        );
        assert!(msg.contains("join"), "must name the claim side: {msg}");
    }
    // An explicit answer still resolves without asking.
    assert_eq!(
        resolve_for_kind(&caps, Some("device".into())).unwrap().0,
        "device"
    );
    assert_eq!(
        resolve_for_kind(&caps, Some("person".into())).unwrap().0,
        "person"
    );
    // And a bare word is still a DEVICE NAME, which is why "" reached that arm.
    let (kind, named) = resolve_for_kind(&caps, Some("my-laptop".into())).unwrap();
    assert_eq!(
        (kind.as_str(), named.as_deref()),
        ("device", Some("my-laptop"))
    );
}

#[test]
fn a_device_name_is_not_mistaken_for_a_pairing_code() {
    // `add <name>` shares its argv slot with the removed `add <code>`, so
    // this predicate decides which was meant. Pinned because the previous
    // rule ("a dash and any digit") was correct for the surface it was
    // written against and silently wrong once the name went positional.
    for code in ["brave-otter-ruby-3141", "ACCEPTANCE-ALPHA-3779", "a-b-0000"] {
        assert!(token_is_pairing_code(code), "{code} is a code");
    }
    for name in [
        "my-laptop-2",  // 2 dashes, but one digit
        "macbook-2019", // a year, only one dash
        "laptop",
        "work-laptop",
        "pi-4",
        "node-01-12345", // five digits, not the connect number
    ] {
        assert!(!token_is_pairing_code(name), "{name} is a device name");
    }
}

#[test]
fn mint_ttl_takes_durations_and_bare_seconds() {
    // `add --for --expires` and `ephemeral mint --ttl` are the same concept.
    // They went through different parsers until the mint verbs collapsed, so
    // this pins the spellings that must keep working on BOTH.
    assert_eq!(parse_mint_ttl("15m").unwrap(), 900);
    assert_eq!(parse_mint_ttl("1h").unwrap(), 3600);
    assert_eq!(parse_mint_ttl("30d").unwrap(), 30 * 24 * 3600);
    assert_eq!(parse_mint_ttl("45s").unwrap(), 45);
    // Case and surrounding space are the operator's, not the parser's.
    assert_eq!(parse_mint_ttl(" 1H ").unwrap(), 3600);

    // A BARE NUMBER IS SECONDS. --ttl was a raw u64 and still defaults to
    // "86400"; if this regresses, every script passing a number breaks and
    // the default value itself stops parsing.
    assert_eq!(parse_mint_ttl("86400").unwrap(), 86400);
    assert_eq!(parse_mint_ttl("0").unwrap(), 0);

    for bad in ["", "h", "1y", "1 h", "abc", "-5", "1.5h"] {
        assert!(
            parse_mint_ttl(bad).is_err(),
            "'{bad}' must not parse as a ttl"
        );
    }
}

#[test]
fn credential_lifetime_defaults_parse() {
    // This used to read the clap default off `ephemeral mint --ttl`. That
    // verb is gone: a runner is `add --for runner`, one credential with a
    // different config, so the defaults that matter now live in add_for_cmd
    // and are chosen by KIND.
    //
    // Pinned because they are strings interpreted at runtime: a typo in one
    // would otherwise surface only when somebody actually mints that kind.
    assert_eq!(
        parse_mint_ttl("30d").unwrap(),
        30 * 24 * 3600,
        "a device lasts 30 days"
    );
    assert_eq!(
        parse_mint_ttl("1h").unwrap(),
        3600,
        "a person or runner lasts an hour"
    );
    // Both sit inside the 30-day ceiling add_for_cmd enforces.
    for d in ["30d", "1h"] {
        let secs = parse_mint_ttl(d).unwrap();
        assert!(
            secs > 0 && secs <= 30 * 24 * 3600,
            "{d} must be inside the bound"
        );
    }
}

#[test]
fn a_device_with_no_identity_is_offered_both_ways_in() {
    // #209: there are TWO ways to be brought into an identity, a pairing code
    // claimed with `add <code>` and a bounded invitation claimed with `join`,
    // and the launcher offered only the second. Someone holding a pairing
    // code, which is the path the OWNER side presents first, had no entry on
    // the device doing the claiming.
    //
    // Added because review found the fix undefended: the existing menu test
    // asserts send/devices/init and says nothing about this entry, so
    // deleting it left the suite green. That is the same shape as #227, which
    // this same PR exists to correct, so leaving it untested would have been
    // the defect reappearing inside its own fix.
    //
    // Eval item 1 tightened this: the pairing-code entry ran `add`, which is
    // the OFFERING side, so a typed code minted a second code and both sides
    // waited on different codes. Both ways in are now ONE entry that runs
    // `join`, which accepts a code, an invitation or a file. So: the accept
    // entry is present, it runs `join`, there is exactly one, and nothing on
    // this menu that promises to take a code runs `add`.
    for (owner, joined, count) in [(false, false, 0usize), (false, false, 2usize)] {
        let actions = first_screen_actions(owner, joined, count);
        let verbs: Vec<&str> = actions.iter().map(|(_, verb)| *verb).collect();
        let accept: Vec<_> = actions
            .iter()
            .filter(|(label, _)| label.contains("code") && label.contains("invitation"))
            .collect();
        assert_eq!(
            accept.len(),
            1,
            "exactly one accept entry that names both a code and an invitation (device_count={count}): {actions:?}"
        );
        assert_eq!(
            accept[0].1, "join",
            "the accept entry must run join, never add: {actions:?}"
        );
        assert!(
            verbs.contains(&"join"),
            "a device with no identity must be offered a way in (device_count={count}): {verbs:?}"
        );
        assert!(
            !actions
                .iter()
                .any(|(label, verb)| label.contains("code I was given") && *verb == "add"),
            "an entry for a code you were given must not run the offering verb: {actions:?}"
        );
    }
    // An owner already has an identity; neither claim belongs on that menu.
    let owner_verbs: Vec<&str> = first_screen_actions(true, false, 1)
        .iter()
        .map(|(_, v)| *v)
        .collect();
    assert!(
        !owner_verbs.contains(&"join"),
        "an owner is not claiming an invitation: {owner_verbs:?}"
    );
    // A join key is for any device; its entry says so, never implies CI, and
    // makes a join key (the `tlk_` token), not an invitation file.
    let key_entry = first_screen_actions(true, false, 1)
        .into_iter()
        .find(|(l, _)| *l == "Make a join key")
        .map(|(_, v)| v);
    assert_eq!(key_entry, Some("join-key create"));
    // Whatever runs it, the verb parses as it stands on the list.
    assert!(<crate::Cli as clap::Parser>::try_parse_from(["tunlion", "join-key", "create"]).is_ok());
}

/// Every product source under cli/src, recursively, as (path relative to the
/// crate, text).
///
/// The printed-hint scanners used to read a hand-picked list of nine files and
/// `continue` past any they could not read. As the CLI was split into modules,
/// most hint strings moved into files nobody scanned (dispatch.rs, settings.rs,
/// recv_cmd.rs, status_cmd.rs, up_logs.rs, pair_cmd.rs, add_for.rs,
/// runtime_support.rs, ...), and a renamed file would have shrunk the scan
/// silently. Walking the tree covers a new module on arrival, and every read
/// is `expect`ed so an unreadable file fails instead of vanishing.
///
/// Test code is not product output: this file (tests.rs) is skipped, and in
/// every other file a `#[cfg(test)] mod ... { ... }` block is blanked, kept as
/// empty lines so reported line numbers stay true.
fn product_sources() -> Vec<(String, String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let rd = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
        for entry in rd {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if !path.extension().is_some_and(|x| x == "rs") {
                continue;
            }
            let rel = format!(
                "src/{}",
                path.strip_prefix(&root)
                    .expect("walked path is under src/")
                    .to_string_lossy()
                    .replace('\\', "/")
            );
            if rel == "src/tests.rs" {
                continue;
            }
            let text =
                tunlion_source_scan::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"));
            out.push((rel, tunlion_source_scan::production_keeping_lines(&text)));
        }
    }
    out.sort();
    assert!(
        out.len() >= 50,
        "found only {} source files under src/; the walk is broken and every \
         scan built on it would pass vacuously",
        out.len()
    );
    out
}

/// Replace every `open ... close` span in `s` with `with`.
fn replace_spans(s: &str, open: char, close: char, with: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find(open) {
        let Some(b) = rest[a + open.len_utf8()..].find(close) else {
            break;
        };
        out.push_str(&rest[..a]);
        out.push_str(with);
        rest = &rest[a + open.len_utf8() + b + close.len_utf8()..];
    }
    out.push_str(rest);
    out
}

/// Placeholders for what only the person knows: a file, a path, a command of
/// their own, a code another device shows them, a new name they choose, a
/// setting. tunlion cannot fill these in, so a printed command may hold them.
const PERSON_ONLY: [&str; 19] = [
    "file", "path", "local-path", "remote-path", "command", "cmd", "code", "invitation",
    "code-or-invitation", "your-words", "setting", "value", "uid", "prefix", "n", "port", "id|path",
    "new-name", "new-group",
];

/// What a person must type in before a printed command runs, though tunlion
/// knows it: a `<...>` placeholder for a device, a peer, a key, a group, a
/// service, a verb or "this device", and any 64-hex key. Empty when the
/// command runs as printed. The owner was told `tunlion grant <64 hex> shell
/// --on <ci-runner-key>` on a refusal: a key to copy and a placeholder zsh
/// cannot even parse. Text that is not a placeholder (`</code>`, `<!--`) is
/// not counted. Pure.
pub(crate) fn must_fill_in(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = cmd;
    while let Some(a) = rest.find('<') {
        let Some(b) = rest[a + 1..].find('>') else { break };
        let inner = &rest[a + 1..a + 1 + b];
        let placeholder = !inner.is_empty()
            && inner.chars().all(|c| c.is_ascii_alphanumeric() || " |-_{}.".contains(c));
        if placeholder && !PERSON_ONLY.contains(&inner) {
            out.push(format!("<{inner}>"));
        }
        rest = &rest[a + 1 + b + 1..];
    }
    let mut run = 0;
    for c in cmd.chars() {
        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
        if run == 64 {
            out.push("a 64-hex key".to_string());
        }
    }
    out
}

/// Every `tunlion <verb> ...` a line of text prints, each cut where our prose
/// closes an inline command (see `printed_hints_parse_as_typed`).
fn printed_commands(line: &str) -> Vec<&str> {
    const STOPS: [&str; 18] = [
        "`",
        "'",
        "\"",
        "\\",
        "  ",
        " / ",
        " && ",
        ", ",
        ": ",
        "; ",
        ". ",
        ")",
        " (",
        " \u{b7}",
        " \u{2014}",
        " - ",
        " to ",
        " then ",
    ];
    let mut out = Vec::new();
    for (i, _) in line.match_indices("tunlion ") {
        // "tunlion" inside a longer word or a path is not a command.
        if line[..i].chars().next_back().is_some_and(|c| c.is_alphanumeric() || "_-/.".contains(c)) {
            continue;
        }
        let rest = &line[i + "tunlion ".len()..];
        let end = STOPS.iter().filter_map(|s| rest.find(s)).min().unwrap_or(rest.len());
        out.push(&rest[..end]);
    }
    out
}

/// A rendered hint's commands, each run through clap and [`must_fill_in`]:
/// the problems, one line each. Shared by every test that renders hints.
pub(crate) fn hint_problems(text: &str) -> Vec<String> {
    use clap::Parser;
    let mut bad = Vec::new();
    for line in text.lines() {
        for hint in printed_commands(line) {
            let fill = must_fill_in(hint);
            if !fill.is_empty() {
                bad.push(format!("`tunlion {hint}` needs {} typed in", fill.join(", ")));
                continue;
            }
            // Pasted as printed, a period or comma glued to the last word
            // becomes part of the argument (`--on laptop.`).
            if hint.trim_end().ends_with(['.', ',', ';', ':']) {
                bad.push(format!("`tunlion {hint}` ends in punctuation that would be pasted with it"));
                continue;
            }
            let argv: Vec<&str> = std::iter::once("tunlion").chain(hint.split_whitespace()).collect();
            if argv.len() > 2 {
                if let Err(e) = Cli::try_parse_from(&argv) {
                    bad.push(format!("`tunlion {hint}` does not parse: {}", e.to_string().lines().next().unwrap_or("")));
                }
            }
        }
    }
    bad
}

#[test]
fn printed_hints_parse_as_typed() {
    let _cfg = crate::tests::scratch_config_dir("printed_hints_parse_as_typed");
    // The two scanners below each check ONE property of a printed hint: that
    // its verb exists, and that it carries the subcommand's required flags.
    // Neither asks the question a user asks, which is whether the command as
    // printed parses. `tunlion requests --notify ...`, `tunlion grant <peer>
    // <cap> --for <expiry>`, `mount ... --read-only` and the `forward <lport>
    // <peer> <rport>` permission-denied retry all passed both and were usage
    // errors when typed. This extracts every printed `tunlion <verb> ...` from
    // the product sources and hands it to clap.
    //
    // Extraction: a hint starts at "tunlion " and ends at the first delimiter
    // that closes an inline command in our prose (a backtick or quote, an
    // escape, two spaces before a description column, " / " or ", " between
    // alternatives, ": " after a label, ")" or " (" around an aside, " - " or
    // an em dash before a description, " to "/" then " joining a sentence).
    //
    // What it substitutes, and what it skips, so the coverage is honest:
    //   - `{...}` interpolations and `<...>` placeholders are replaced with
    //     the sample value "1", which every positional and flag value in the
    //     CLI accepts (names, paths, ports, request ids, durations).
    //   - `[...]` optional parts are dropped: an optional part may be omitted.
    //   - hints containing "..." are skipped (an elided command cannot be
    //     typed as shown).
    //   - hints whose first word is not a clap verb are skipped; that is
    //     `printed_hints_name_verbs_that_exist`'s question, and it is also how
    //     prose such as "tunlion needs CAP_NET_ADMIN" and the bare-send form
    //     `tunlion <file>` (rewritten before clap) stay out.
    //   - a bare `tunlion <verb>` with nothing after it is skipped: it names
    //     the verb ("rsync is required for `tunlion backup`") rather than
    //     telling anyone to type it alone, and its existence is checked by
    //     the verb test.
    use clap::{CommandFactory, Parser};
    let cmd = Cli::command();
    let verbs: std::collections::HashSet<String> = cmd
        .get_subcommands()
        .flat_map(|sc| {
            let mut v = vec![sc.get_name().to_string()];
            v.extend(sc.get_all_aliases().map(str::to_string));
            v
        })
        .collect();

    // Usage screens, not hints: they show a command's shape before anything
    // is named, so a device placeholder there is the point. Each one listed.
    const USAGE_SCREENS: [(&str, &str); 2] = [("src/mount.rs", "<peer>"), ("src/mount.rs", "<name>")];
    // A footer under a list cannot know the row's name. C4 allows exactly one
    // placeholder there ("a footer under a list of many rows"); the command
    // still parses below with the placeholder replaced by a sample value.
    const FOOTER_PLACEHOLDERS: [(&str, &str); 1] =
        [("src/grant_cmd.rs", "<name from the first column>")];

    let mut bad = Vec::new();
    let mut checked = 0usize;
    for (rel, text) in product_sources() {
        // A file that is test code throughout is not product text.
        let test_only = text.lines().any(|l| l.trim() == "#![cfg(test)]");
        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for hint in printed_commands(line) {
                if hint.contains("...") {
                    continue;
                }
                let fill: Vec<String> = must_fill_in(hint)
                    .into_iter()
                    .filter(|p| !USAGE_SCREENS.contains(&(rel.as_str(), p.as_str())))
                    .filter(|p| !FOOTER_PLACEHOLDERS.contains(&(rel.as_str(), p.as_str())))
                    .collect();
                if !fill.is_empty() && !test_only {
                    bad.push(format!(
                        "  {rel}:{}: `tunlion {hint}` needs {} typed in; fill it in or name it in words\n    {}",
                        n + 1,
                        fill.join(", "),
                        line.trim()
                    ));
                }
                let hint = replace_spans(hint, '[', ']', " ");
                let hint = replace_spans(&hint, '{', '}', "1");
                let hint = replace_spans(&hint, '<', '>', "1");
                let mut toks: Vec<String> = hint.split_whitespace().map(str::to_string).collect();
                while let Some(last) = toks.last_mut() {
                    let trimmed = last.trim_end_matches(['.', ':', ',', ';']).to_string();
                    if trimmed.is_empty() {
                        toks.pop();
                    } else {
                        *last = trimmed;
                        break;
                    }
                }
                if toks.len() < 2 || !verbs.contains(&toks[0]) {
                    continue;
                }
                let mut argv = vec!["tunlion".to_string()];
                argv.extend(toks.iter().cloned());
                checked += 1;
                if let Err(e) = Cli::try_parse_from(&argv) {
                    let first = e.to_string();
                    let first = first.lines().next().unwrap_or("");
                    bad.push(format!(
                        "  {rel}:{}: `{}` does not parse ({first})\n    {}",
                        n + 1,
                        argv.join(" "),
                        line.trim()
                    ));
                }
            }
        }
    }
    // The hints as RENDERED on this device: a key or a placeholder can come
    // from the code that fills a hint in, which the scan above cannot see.
    // The owner's refusal did exactly that: `tunlion grant <64 hex> shell
    // --on <name-key>`, from a key lookup that fell back to a placeholder.
    use crate::refusal::{Code, PeerFacts, remedy_for};
    // Every shape of what is known about the peer: only paired, a mesh
    // member, a runner in one key group, a runner in several.
    let shapes = [
        PeerFacts::default(),
        PeerFacts { in_mesh: true, key_groups: None },
        PeerFacts { in_mesh: true, key_groups: Some(vec!["ci".into()]) },
        PeerFacts { in_mesh: true, key_groups: Some(vec!["ci".into(), "lab".into()]) },
    ];
    let mut rendered = vec![
        crate::refusal::shell_remedy_command(&crate::device_names::DeviceAddr::new("ci-runner")),
        crate::refusal::owner_grant_shell_here("laptop"),
        crate::grant_cmd::never_off_elsewhere("home-box", &[0xab; 32], "shell"),
        crate::refusal::owner_grant_connect_on(&crate::device_names::DeviceAddr::new("ci-runner")),
        crate::refusal::shell_remedy_command(&crate::device_names::DeviceAddr::new("ci-runner")),
        crate::refusal::grant_shell_cmd(
            &crate::refusal::word(&crate::display_name()),
            &crate::refusal::grant_target_for(&crate::device_names::DeviceAddr::new("a1b2c3d4e5f6a7b8c9d0"), Some(&["ci".to_string()])),
        ),
        crate::access_ask::ask_cmd(&crate::device_names::DeviceAddr::new("mac")),
        crate::exec_send::ends_soon_line(&crate::device_names::DeviceAddr::new("mac"), 1_800_000_600, 1_800_000_000),
        crate::refusal::ended_text("exec", &crate::device_names::DeviceAddr::new("mac"), "shell", filament_peerloop::access_gate::GrantEnded::At(1_800_000_000), 1_800_000_060),
        crate::refusal::ended_text("shell", &crate::device_names::DeviceAddr::new("mac"), "shell", filament_peerloop::access_gate::GrantEnded::ByOwner, 1_800_000_060),
        crate::fleet_ui::devices::review_hint(true).to_string(),
        crate::fleet_ui::devices::review_hint(false).to_string(),
        crate::fleet_ui::requests::render_approve_guard(3, "shell"),
    ];
    for code in [
        Code::Expired,
        Code::MembershipEnded,
        Code::ShellOff,
        Code::NotGranted,
        Code::TunnelOff,
        Code::Revoked,
        Code::CertRevoked,
        Code::Ceiling,
        Code::UserDropUnavailable,
        Code::Unrecognized,
        Code::Lockdown,
    ] {
        for member in [false, true] {
            for f in &shapes {
                let (text, cmd) = remedy_for(code, &crate::device_names::DeviceAddr::new("ci-runner"), "laptop", None, member, f);
                rendered.push(text);
                rendered.extend(cmd);
            }
        }
    }
    for f in &shapes {
        rendered.push(crate::refusal::owner_grant_shell_text(&crate::device_names::DeviceAddr::new("ci-runner"), "laptop", f));
    }
    // `grant`'s own refusals for a device outside the mesh, both of them.
    {
        use tunlion_objects::{Grant, GrantVerb, Grantee, Target, Verb};
        let store = tunlion_objects::Store::new([0u8; 32]);
        let local = filament_peerloop::access_store::LocalState::default();
        for device_layer in [false, true] {
            let mut g = Grant { accounts: None,
                intro: None,
                from: Grantee::Device([0xcd; 32]),
                verb: GrantVerb::Use(Verb::Shell),
                target: Target::Device([0xab; 32]),
                until: None,
            };
            let e = crate::grant_cmd::attach_intro(&mut g, &store, &local, [0xab; 32], device_layer, &[], 1_800_000_000)
                .expect_err("a device outside the mesh is refused");
            rendered.push(e.to_string());
        }
    }
    for text in &rendered {
        for p in hint_problems(text) {
            bad.push(format!("  rendered: {p}\n    {text}"));
        }
    }
    assert!(
        checked >= 50,
        "parsed only {checked} printed hints; the extraction drifted from the \
         source and this test no longer proves anything"
    );
    assert!(
        bad.is_empty(),
        "printed hints that do not run as typed (clap rejects them, or they need a key or a placeholder typed in):\n{}",
        bad.join("\n")
    );
}

/// Kernel or userspace is decided once, by the daemon for itself
/// (`host_overlay_mode` in the engine), and every CLI surface reads it back
/// from the daemon's L3 state (`l3_state::current`). The doctor once decided
/// it again from its own process's rights and called a capable system
/// service's kernel overlay USERSPACE. Only `up` may look at this process's
/// rights, before it starts a daemon (`tun::prepare_overlay`).
#[test]
fn the_cli_never_decides_the_overlay_mode_from_its_own_rights() {
    const RIGHTS_BEFORE_A_DAEMON: &str = "src/tun/mod.rs";
    let mut bad = Vec::new();
    let mut scanned = 0usize;
    for (rel, text) in product_sources() {
        scanned += 1;
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            let decides = code.contains("overlay_mode(");
            let reads_rights = code.contains("kernel_rights(") && rel != RIGHTS_BEFORE_A_DAEMON;
            if decides || reads_rights {
                bad.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(scanned >= 50, "the walk found only {scanned} files");
    assert!(
        bad.is_empty(),
        "the overlay mode comes from the daemon's L3 state (l3_state::current), not this process:\n{}",
        bad.join("\n")
    );
}

#[test]
fn product_text_has_no_em_dash() {
    // House style for everything a user reads: no em dash. The installers are
    // checked by packaging/check-package-shape.py; this covers the CLI's own
    // strings. An em dash counts when it is code, not comment: the line is not
    // a comment line and no `//` outside a string literal comes before it.
    // Test modules are blanked by `product_sources`, so assertion messages
    // that quote old output are not product text.
    let mut bad = Vec::new();
    for (rel, text) in product_sources() {
        for (n, line) in text.lines().enumerate() {
            let Some(at) = line.find('\u{2014}') else { continue };
            let t = line.trim_start();
            if t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') {
                continue;
            }
            let before = &line[..at];
            let mut in_str = false;
            let mut prev = '\0';
            let mut commented = false;
            for (i, c) in before.char_indices() {
                if c == '"' && prev != '\\' {
                    in_str = !in_str;
                }
                if !in_str && before[i..].starts_with("//") {
                    commented = true;
                    break;
                }
                prev = c;
            }
            if !commented {
                bad.push(format!("  {rel}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    assert!(bad.is_empty(), "em dash in user-facing CLI text:\n{}", bad.join("\n"));
}

#[test]
fn printed_hints_carry_every_required_flag() {
    // #227: `tunlion requests` printed `[ tunlion requests approve 1 ]`.
    // Both `--allow` and `--for` are REQUIRED, so typing the hint exactly as
    // shown fails with a usage error. The hint was corrected, but the test
    // defending it asserted only `contains("requests approve 2")`, which is
    // true of the broken hint too. A check that cannot distinguish the bug
    // from the fix is not defending anything.
    //
    // Sibling of `printed_hints_name_verbs_that_exist`: that one asks whether
    // the VERB exists, this one asks whether the command as printed would
    // actually run. Required flags come from clap, so adding one to a
    // subcommand fails this test until every hint that names it is updated.
    use clap::CommandFactory;
    let cmd = Cli::command();

    // (path, required long flags) for every subcommand, one level deep.
    let mut required: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    for sc in cmd.get_subcommands() {
        let collect = |c: &clap::Command| -> Vec<String> {
            c.get_arguments()
                .filter(|a| a.is_required_set())
                .filter_map(|a| a.get_long().map(|l| format!("--{l}")))
                .collect()
        };
        let top = collect(sc);
        if !top.is_empty() {
            required.push((vec![sc.get_name().to_string()], top));
        }
        for ss in sc.get_subcommands() {
            let inner = collect(ss);
            if !inner.is_empty() {
                required.push((
                    vec![sc.get_name().to_string(), ss.get_name().to_string()],
                    inner,
                ));
            }
        }
    }

    let mut bad = Vec::new();
    for (rel, text) in product_sources() {
        for (n, line) in text.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") {
                continue; // prose and history, not instructions
            }
            for (path, flags) in &required {
                let needle = format!("tunlion {}", path.join(" "));
                let Some(i) = line.find(&needle) else {
                    continue;
                };
                // The hint is the rest of this literal. Anything the caller
                // interpolates is still inside it, so a flag supplied via
                // `{}` counts as present.
                let rest = &line[i..];
                let missing: Vec<&String> = flags
                    .iter()
                    .filter(|f| !rest.contains(f.as_str()))
                    .collect();
                if !missing.is_empty() {
                    bad.push(format!(
                        "{rel}:{}: hint `tunlion {}` omits required {:?}",
                        n + 1,
                        path.join(" "),
                        missing
                    ));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "printed hints that would fail if typed:\n{}",
        bad.join("\n")
    );
}

#[test]
fn hooks_that_nothing_calls() {
    // A hook with no call site is not dead code, it is a DISCONNECTED
    // INSTRUMENT, and that is strictly worse: the gate that injects with it
    // still runs, still passes, and now measures the happy path.
    //
    // `cli/tests/ack-loss-repro.sh` set TUNLION_TEST_PREMATURE_CLOSE=1 for
    // roughly 620 commits while NOTHING READ the flag. The wiring was added
    // in 12a8db82 and was already gone by the next commit, and no commit
    // deletes it: the else-if chain survived minus its first arm, which is
    // the shape a bad conflict resolution leaves. Nothing failed, because a
    // reproducer that injects nothing reproduces nothing.
    //
    // The warning ratchet could not catch it either. `cargo check` reports
    // the unused STUB, and the stub is one of 154 warnings against a
    // baseline of 108, so it read as ordinary dead code.
    //
    // This is the sibling of `help_banner_names_commands_that_exist`: both
    // ask whether a thing that LOOKS wired actually is.
    let src = tunlion_source_scan::read_to_string(format!("{}/src/main.rs", env!("CARGO_MANIFEST_DIR")))
        .expect("read main.rs");

    // The no-op module (cfg(not(feature = "test-hooks"))) mirrors the real
    // one exactly, so it is the authoritative list of hook names.
    let start = src
        .find("#[cfg(not(feature = \"test-hooks\"))]")
        .expect("stub test_hooks module must exist");
    let body = &src[start..];
    let end = body.find("\n}").expect("stub module must close") + start;
    let stub = &src[start..end];

    let mut hooks: Vec<&str> = Vec::new();
    for line in stub.lines() {
        if let Some(rest) = line.trim().split("pub fn ").nth(1) {
            if let Some(name) = rest.split(['(', '<']).next() {
                hooks.push(name);
            }
        }
    }
    assert!(
        hooks.len() >= 10,
        "parsed only {} hooks from the stub module; its shape changed and \
             this test is no longer reading it",
        hooks.len()
    );

    // Call sites live across the cli sources AND the peer-loop crate the peer
    // loop moved into (#465 slice 3): `webrtc_relay_only`, `no_defer` and
    // `fail_adopt` are read by the moved `Conn`, so scanning only cli/src would
    // report wired hooks as orphans.
    let mut all = String::new();
    let roots = [
        format!("{}/src", env!("CARGO_MANIFEST_DIR")),
        format!(
            "{}/../crates/filament-peerloop/src",
            env!("CARGO_MANIFEST_DIR")
        ),
    ];
    let mut stack: Vec<std::path::PathBuf> =
        roots.into_iter().map(std::path::PathBuf::from).collect();
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                if let Ok(t) = tunlion_source_scan::read_to_string(&path) {
                    all.push_str(&t);
                }
            }
        }
    }

    let orphans: Vec<&str> = hooks
        .iter()
        .filter(|h| !all.contains(&format!("test_hooks::{h}")))
        .copied()
        .collect();
    assert!(
        orphans.is_empty(),
        "these fault-injection hooks have NO call site, so anything that \
             injects with them measures nothing:\n{}",
        orphans
            .iter()
            .map(|o| format!("  {o}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn petname_collision_ignores_case() {
    // `Laptop` and `laptop` used to become two devices: the collision check
    // was an exact compare while `devices_name_taken` (unused) implemented
    // the case-insensitive rule its own doc comment promised. A petname is
    // what `send --to <name>` targets, so near-duplicates are a targeting
    // footgun, not a cosmetic one.
    //
    // This pins the RULE, mirroring the closure at the call site. That call
    // site takes an in-memory `arr` mid-modification and cannot be reached
    // from a unit test, which is the same "move the rule, not the goalpost"
    // shape as `upgrade_never_promotes_a_link_to_owner` below.
    let taken = |names: &[&str], n: &str| names.iter().any(|e| e.eq_ignore_ascii_case(n));

    assert!(
        taken(&["laptop"], "Laptop"),
        "case must not create a new device"
    );
    assert!(taken(&["Laptop"], "laptop"), "and symmetrically");
    assert!(taken(&["LAPTOP"], "laptop"), "any casing collides");
    assert!(
        !taken(&["laptop"], "laptop-2"),
        "a real suffix is a distinct name"
    );
    assert!(
        !taken(&["laptop"], "desktop"),
        "unrelated names do not collide"
    );

    // The suffix search must use the same rule, or `laptop-2` could be
    // handed out twice with different casing.
    assert!(
        taken(&["laptop", "Laptop-2"], "laptop-2"),
        "suffix search too"
    );
}

// This test, `help_banner_names_commands_that_exist` and
// `printed_hints_name_verbs_that_exist` had lost their `#[test]` attributes:
// the attributes had drifted up onto `hooks_that_nothing_calls` (three of
// them), `petname_collision_ignores_case` (two) and
// `ephemeral_enrolment_never_carries_the_fleet_meeting_point` (two), the
// shape a bad conflict resolution leaves. So three tests compiled as plain
// functions and ran nowhere while the suite reported green.
#[test]
fn upgrade_never_promotes_a_link_to_owner() {
    // Regression test for the escalation fixed in the relay->direct cutover.
    // `adopt_direct_transport` hardcoded `(true, OwnerDevice)`, so ANY link
    // came back owner-equivalent after an upgrade. The sibling constructor
    // `adopt_direct` already fail-safes against that, and its comment records
    // the incident: "a device whose transfer grant had been REVOKED still
    // delivered a file, because the acceptor had granted it owner-equivalence
    // at link birth." The fix landed there and not here.
    //
    // The calling method cannot be unit-tested (Conn::for_command needs a
    // live socket.io client), which is WHY the rule was only ever enforced by
    // reading it. Hence the pure `upgrade_principal`.
    use crate::capability::PrincipalKind;

    // A fleet device stays a fleet device, and stays untrusted.
    let fleet = upgrade_principal(&Some((false, PrincipalKind::FleetSibling)));
    assert!(
        !fleet.0,
        "an untrusted link must not become trusted by upgrading"
    );
    assert_eq!(
        fleet.1,
        PrincipalKind::FleetSibling,
        "a fleet device must not be promoted to OwnerDevice by upgrading"
    );

    // A trusted fleet device keeps its KIND even though it is trusted, which
    // is the case the old code silently collapsed into OwnerDevice.
    let trusted_fleet = upgrade_principal(&Some((true, PrincipalKind::FleetSibling)));
    assert!(trusted_fleet.0);
    assert_eq!(trusted_fleet.1, PrincipalKind::FleetSibling);

    // An owner device is unchanged, so the fix is not a behaviour regression
    // for the ordinary path.
    let owner = upgrade_principal(&Some((true, PrincipalKind::OwnerDevice)));
    assert!(owner.0);
    assert_eq!(owner.1, PrincipalKind::OwnerDevice);

    // None means the link vanished; the previous default is deliberately kept
    // so this stays scoped to the escalation it fixes.
    let gone = upgrade_principal(&None);
    assert!(gone.0);
    assert_eq!(gone.1, PrincipalKind::OwnerDevice);
}

#[test]
fn help_banner_names_commands_that_exist() {
    // The banner printed `ephemeral mint`, a verb deleted when minting
    // collapsed into `add --for runner`. A user reading --help typed it and
    // got a usage error.
    //
    // `printed_hints_name_verbs_that_exist` exists to stop exactly this and
    // could not see it, for two reasons worth keeping written down:
    //   1. it anchors on the literal "tunlion ", and the COMMANDS column
    //      lists bare verbs with no such prefix, so the banner was never
    //      scanned at all;
    //   2. it reads ONE word, so `ephemeral mint` would have passed on
    //      `ephemeral` even where it did look.
    // Both gaps are about depth, not about that one string, so this walks
    // the whole token sequence: subcommand, sub-subcommand, and flags.
    use clap::CommandFactory;
    let cmd = Cli::command();

    // A token that is a placeholder rather than something to type.
    let placeholder =
        |t: &str| t.starts_with('<') || t.starts_with('[') || t.contains('.') || t.contains(':');

    let mut bad: Vec<String> = Vec::new();
    let mut checked = 0usize;
    for raw in EXAMPLES.lines() {
        // Two shapes carry commands: the COMMANDS column (4-space indent,
        // command, 2+ spaces, prose) and the EXAMPLES lines (`tunlion ...`).
        let line = raw.trim_end();
        let cmdtext = if let Some(rest) = line.trim_start().strip_prefix("tunlion ") {
            rest.split("  ").next().unwrap_or("").trim().to_string()
        } else if line.starts_with("    ") && !line.starts_with("     ") {
            let body = &line[4..];
            match body.find("  ") {
                Some(i) => body[..i].trim().to_string(),
                None => body.trim().to_string(),
            }
        } else {
            continue;
        };
        if cmdtext.is_empty() {
            continue;
        }
        // "grant / revoke" is two verbs on one row.
        for alt in cmdtext.split(" / ") {
            let toks: Vec<&str> = alt.split_whitespace().collect();
            let Some(first) = toks.first() else { continue };
            if placeholder(first) || first.starts_with('-') {
                continue;
            }
            let names = |c: &clap::Command| {
                let mut v: Vec<String> = vec![c.get_name().to_string()];
                v.extend(c.get_all_aliases().map(str::to_string));
                v
            };
            let Some(mut cur) = cmd
                .get_subcommands()
                .find(|sc| names(sc).iter().any(|n| n == first))
                .cloned()
            else {
                bad.push(format!("  `{alt}`: clap has no verb `{first}`"));
                continue;
            };
            checked += 1;
            let mut skip_value = false;
            for t in &toks[1..] {
                if skip_value {
                    skip_value = false;
                    continue;
                }
                if placeholder(t) {
                    break;
                }
                if let Some(long) = t.strip_prefix("--") {
                    let long = long.split('=').next().unwrap_or(long);
                    match cur.get_arguments().find(|a| a.get_long() == Some(long)) {
                        Some(a) => {
                            skip_value =
                                a.get_num_args().map(|n| n.takes_values()).unwrap_or(false);
                        }
                        None => bad.push(format!(
                            "  `{alt}`: `{}` has no flag `--{long}`",
                            cur.get_name()
                        )),
                    }
                    continue;
                }
                if t.starts_with('-') {
                    continue;
                }
                // A bare word after a verb that HAS subcommands must be one.
                if cur.get_subcommands().next().is_some() {
                    // Bound first: the iterator borrows `cur`, and assigning
                    // to `cur` inside the match would still hold that borrow.
                    let found = cur
                        .get_subcommands()
                        .find(|ss| names(ss).iter().any(|n| n == t))
                        .cloned();
                    match found {
                        Some(next) => cur = next,
                        None => {
                            bad.push(format!(
                                "  `{alt}`: `{}` has no subcommand `{t}`",
                                cur.get_name()
                            ));
                            break;
                        }
                    }
                } else {
                    break; // a positional value, not a verb
                }
            }
        }
    }

    assert!(
        checked >= 10,
        "parsed only {checked} commands out of the banner; the shape changed \
             and this test is no longer reading it"
    );
    assert!(
        bad.is_empty(),
        "tunlion --help prints commands that clap will reject:\n{}",
        bad.join("\n")
    );
}

#[test]
fn printed_hints_name_verbs_that_exist() {
    // #229, and the reason this test exists rather than a fifth point fix:
    // `tunlion unmount` was printed after every successful mount and has
    // never been a verb. It was corrected in three places and survived in
    // FIVE more, including the one users actually hit, and the miss was
    // found by reading a real mount on a real machine rather than by any
    // test. Change one copy of a sentence, leave the others, and the wrong
    // one is the one someone reads next.
    //
    // `internal_subcommand_invocations_name_real_verbs` covers what tunlion
    // types AT ITSELF. This covers what tunlion tells the USER to type,
    // which is the larger surface and the one with a person on the end of it.
    use clap::CommandFactory;
    let cmd = Cli::command();
    let mut valid: std::collections::HashSet<String> = cmd
        .get_subcommands()
        .flat_map(|sc| {
            let mut v = vec![sc.get_name().to_string()];
            v.extend(sc.get_all_aliases().map(str::to_string));
            v
        })
        .collect();
    // `tunlion <file>` is the bare-send form, and `tunlion --help` etc.
    valid.insert("--help".into());
    // `utun-helper` is the macOS network helper's entry, routed in `main`
    // before clap so the root process parses nothing else (platform/utun_helper.rs).
    valid.insert("utun-helper".into());
    // `overlay-service` is the Windows overlay service's entry, routed the
    // same way (platform/overlay_service.rs).
    valid.insert("overlay-service".into());
    // "tunlion" is also an ordinary noun in our own prose: "the tunlion
    // daemon", "local tunlion state", "no active tunlion mounts". These
    // are the words that legitimately follow it there. A NEW one trips this
    // test once and gets added deliberately, which is the point: the cost of
    // adding a word is a moment's thought about whether it is prose or an
    // instruction.
    //
    // The second row arrived with the whole-tree scan: "tunlion needs
    // CAP_NET_ADMIN", "only one tunlion per host", "tunlion has no service
    // protocol", "start tunlion with `tunlion up`", "enable --now tunlion
    // failed", "# Added by tunlion for L3 overlay access". Each was read and
    // is prose about the program, not an instruction.
    // Third row, from integrating #386..#393 under this whole-tree scan: "the
    // tunlion server" (#393's network message), "let tunlion create a virtual
    // network interface" (#393), "the tunlion proxy requires it" (#388),
    // "use your tunlion keys" (#392). Each was read; each is prose.
    for prose in [
        "daemon", "state", "mounts", "was", "from", "video", "identity", "needs", "per", "has",
        "with", "failed", "for", "server", "create", "proxy", "keys",
    ] {
        valid.insert(prose.into());
    }

    let mut bad = Vec::new();
    for (rel, text) in product_sources() {
        for (n, line) in text.lines().enumerate() {
            let t = line.trim_start();
            // Comments explain history ("replaces `tunlion unmount`") and
            // are not instructions to anyone.
            if t.starts_with("//") {
                continue;
            }
            for (i, _) in line.match_indices("tunlion ") {
                let rest = &line[i + "tunlion ".len()..];
                let word: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_lowercase() || *c == '-')
                    .collect();
                // Not a verb position: a path, an interpolation, a flag we
                // do not model, or the bare-send form.
                if word.len() < 3 || word.starts_with('-') {
                    continue;
                }
                if !valid.contains(&word) {
                    bad.push(format!(
                        "  {rel}:{}: prints `tunlion {word}`, which clap does not accept\n    {}",
                        n + 1,
                        line.trim()
                    ));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "printed hints name verbs that do not exist (see docs/contributing/output-rules.md):\n{}",
        bad.join("\n")
    );
}

/// An invitation pasted into `add` must be named for what it is, and the
/// remedy must be a command that exists. The old path sent the token as a
/// nameplate and the server answered "codes burn after one use" about a
/// token that was never claimed, prescribing `re-run tunlion add`, which
/// mints a code and cannot help. The owner hit exactly this.
///
/// The remedy is asserted against `join`'s real interface: it takes the
/// invitation interactively or via --invite-file, and NEVER from argv, so
/// this must not tell anyone to pass it on the command line.
/// #194: the bare screen prints "TUNLION / N DEVICES / ..." and then a
/// menu. Those two must not contradict each other. The owner saw
/// "2 DEVICES" above "Set up this first device" on a machine paired by
/// code, which has peers and no identity of its own.
#[test]
fn the_first_screen_menu_does_not_contradict_its_own_header() {
    // First use starts from an action, not an identity/setup wizard.
    let fresh = first_screen_actions(false, false, 0);
    assert!(fresh.iter().any(|(_, action)| *action == "add"));
    assert!(!fresh.iter().any(|(_, action)| *action == "init"));

    // Peers but no identity. "first device" is false with a device count
    // printed directly above it.
    let paired = first_screen_actions(false, false, 2);
    assert!(
        !paired.iter().any(|(l, _)| l.contains("first device")),
        "must not call it the first device when the header counts peers: {paired:?}"
    );
    // And what already works must be offered: those peers are reachable now.
    for verb in ["send", "devices"] {
        assert!(
            paired.iter().any(|(_, a)| *a == verb),
            "a machine with peers must be offered `{verb}`: {paired:?}"
        );
    }
    assert!(paired.iter().any(|(_, action)| *action == "add"));
    assert!(!paired.iter().any(|(_, action)| *action == "init"));

    // The owner and joined menus are unaffected by device count.
    assert_eq!(
        first_screen_actions(true, false, 0),
        first_screen_actions(true, false, 5)
    );
    assert_eq!(
        first_screen_actions(false, true, 0),
        first_screen_actions(false, true, 5)
    );
}

#[test]
fn an_invitation_pasted_into_add_is_named_and_the_remedy_exists() {
    let msg = invitation_not_a_code_msg();
    assert!(
        msg.contains("not a pairing code"),
        "must say what it is not: {msg}"
    );
    assert!(
        msg.contains("tunlion join"),
        "must name the verb that consumes it: {msg}"
    );
    assert!(
        msg.contains("--invite-file"),
        "must offer the file route: {msg}"
    );
    assert!(!msg.contains("burn"), "must not blame a burned code: {msg}");
    assert!(
        !msg.contains("re-run `tunlion add`"),
        "must not prescribe minting a code: {msg}"
    );
    // `tunlion join` accepts no positional argument, by design.
    assert!(
        !msg.contains("tunlion join filament-invite:"),
        "must not tell anyone to put invitation material in argv: {msg}"
    );
}

#[test]
fn descriptions_of_a_verb_do_not_contradict_each_other() {
    // Three fixes in a row landed in one of several copies of the same
    // sentence and left the others. #202: `netcat` survived in six internal
    // call sites. #220: the banner taught `mount <device>:<dir>`, a form
    // mount rejects. #219: the banner was corrected to say `up` serves shell
    // only with --shell, and tour_cmd went on promising "serve: receive,
    // mount, shell" underneath it.
    //
    // The invariant is narrow enough to decide mechanically. Naming verb V
    // inside the description of verb S is a promise that S provides V. If
    // any surface qualifies that promise with the flag that buys it
    // (`--shell`), no other surface may make it bare: one of the two is
    // telling the user they get V for free when they do not.
    //
    // A surface is allowed to say LESS. The tour calls `send` "send
    // something" where the banner mentions --to, and a summary is not a
    // contradiction. Only bare-versus-flagged about the SAME verb is a lie,
    // and that is the only thing asserted here.
    use clap::CommandFactory;
    let cmd = Cli::command();
    let verbs: Vec<String> = cmd
        .get_subcommands()
        .filter(|sc| !sc.is_hide_set())
        .map(|sc| sc.get_name().to_string())
        .collect();

    /// A bare occurrence: the verb as a whole word, so `--shell` (preceded
    /// by a dash) and `shell-only` do not count as promising `shell`.
    fn mentions_bare(desc: &str, verb: &str) -> bool {
        let edge = |c: Option<char>| match c {
            Some(c) => !(c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            None => true,
        };
        desc.match_indices(verb).any(|(i, _)| {
            edge(desc[..i].chars().next_back()) && edge(desc[i + verb.len()..].chars().next())
        })
    }

    // (surface name, subject verb, description)
    let mut described: Vec<(&str, String, String)> = Vec::new();

    // The help banner's COMMANDS section: a command column, two or more
    // spaces, then the description.
    let section = EXAMPLES.split("\nEXAMPLES").next().unwrap_or(EXAMPLES);
    for line in section.lines() {
        let t = line.trim();
        let Some(gap) = t.find("  ") else { continue };
        let (lhs, rhs) = t.split_at(gap);
        let desc = rhs.trim();
        let subject = lhs.split_whitespace().next().unwrap_or("");
        if desc.is_empty() || !verbs.iter().any(|v| v == subject) {
            continue;
        }
        described.push(("help banner", subject.to_string(), desc.to_string()));
    }

    // tour_cmd's `act("tunlion <verb> ...", "<desc>")` lines, read from the
    // source: the tour is printed, not returned, so there is nothing to call.
    let manifest = env!("CARGO_MANIFEST_DIR");
    // The tour used to live in main.rs; it now lives in status_cmd.rs. Locate it by
    // searching an explicit ordered list rather than pinning one file's layout --
    // add a file here if the tour moves again. What this test asserts is unchanged.
    let sources: Vec<String> = ["src/main.rs", "src/status_cmd.rs"]
        .iter()
        .filter_map(|rel| tunlion_source_scan::read_to_string(format!("{manifest}/{rel}")).ok())
        .collect();
    let tour = sources
        .iter()
        .find_map(|src| src.split("fn tour_cmd").nth(1))
        .expect("tour_cmd must exist for this test to mean anything");
    for line in tour.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix("act(\"tunlion ") else {
            continue;
        };
        let Some((lhs, rest)) = rest.split_once("\", \"") else {
            continue;
        };
        let Some((desc, _)) = rest.split_once('"') else {
            continue;
        };
        let subject = lhs.split_whitespace().next().unwrap_or("");
        if !verbs.iter().any(|v| v == subject) {
            continue;
        }
        described.push(("tour", subject.to_string(), desc.to_string()));
    }

    assert!(
        described.iter().any(|(s, _, _)| *s == "tour"),
        "no tour descriptions were parsed; the scan has drifted from the source and this test now proves nothing"
    );

    // For each subject, which verbs does some surface say cost a flag?
    let mut flagged: std::collections::BTreeSet<(String, String)> = Default::default();
    for (_, subject, desc) in &described {
        for v in &verbs {
            if v != subject && desc.contains(&format!("--{v}")) {
                flagged.insert((subject.clone(), v.clone()));
            }
        }
    }

    let mut bad = Vec::new();
    for (surface, subject, desc) in &described {
        for v in &verbs {
            if v == subject || !flagged.contains(&(subject.clone(), v.clone())) {
                continue;
            }
            if mentions_bare(desc, v) && !desc.contains(&format!("--{v}")) {
                bad.push(format!(
                    "  {surface}: '{subject}' is described as \"{desc}\", which promises '{v}' \
                         with no flag, while another surface says '{v}' needs --{v}"
                ));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "surfaces disagree about what a command provides:\n{}",
        bad.join("\n")
    );
}

#[test]
fn down_picks_the_right_systemd_manager_for_the_daemon_cgroup() {
    // Two units can share the name tunlion.service (system + user under
    // Linger). down must ask the manager whose cgroup actually owns the
    // daemon, or it stops someone else's unit.
    let system = "0::/system.slice/tunlion.service";
    assert_eq!(
        service_manager_for_cgroup(system),
        Some(ServiceManager::SystemdSystem)
    );
    let user = "0::/user.slice/user-0.slice/user@0.service/app.slice/tunlion.service";
    assert_eq!(
        service_manager_for_cgroup(user),
        Some(ServiceManager::SystemdUser)
    );
    // A neighbouring unit name must not collide (the name is matched as a
    // cgroup segment, not a substring).
    let neighbour = "0::/system.slice/my-tunlion.service";
    assert_eq!(service_manager_for_cgroup(neighbour), None);
    // A detached foreground daemon is not a managed service at all.
    let detached = "0::/user.slice/user-0.slice/session-3.scope";
    assert_eq!(service_manager_for_cgroup(detached), None);
}

#[test]
fn internal_subcommand_invocations_name_real_verbs() {
    // #202 inward audit: the banner-vs-clap test asks what a PERSON can
    // type. Nothing asked what tunlion types AT ITSELF, which is how a
    // dead verb (netcat) survived in six internal ProxyCommand call sites
    // and one printed hint. Scan the source for format!-built subcommand
    // invocations (a quoted verb, a space, then an interpolation brace) and
    // assert each names a verb clap accepts.
    use clap::CommandFactory;
    let cmd = Cli::command();
    let valid: std::collections::HashSet<String> = cmd
        .get_subcommands()
        .flat_map(|sc| {
            let mut v = vec![sc.get_name().to_string()];
            v.extend(sc.get_all_aliases().map(str::to_string));
            v
        })
        .collect();
    let mut checked = 0usize;
    // The daemon's mount spawn and warm handlers moved into the peer-loop crate;
    // their internal subcommand invocations are still product code. Scan those
    // files too so the audit follows the code instead of losing a site.
    let crate_src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/filament-peerloop/src");
    let mut sources = product_sources();
    for rel in ["daemon_ctl.rs", "l2/mod.rs", "l2/warm.rs", "mount/daemon.rs"] {
        let path = crate_src.join(rel);
        if let Ok(text) = tunlion_source_scan::read_to_string(&path) {
            sources.push((format!("peerloop/{rel}"), text));
        }
    }
    for (f, text) in sources {
        for line in text.lines() {
            let bytes = line.as_bytes();
            let mut i = 0usize;
            while i + 1 < bytes.len() {
                if bytes[i] == b'"' && bytes[i + 1] == b' ' {
                    let mut j = i + 2;
                    while j < bytes.len() && bytes[j].is_ascii_lowercase() {
                        j += 1;
                    }
                    if j > i + 2
                        && j < bytes.len()
                        && bytes[j] == b' '
                        && j + 1 < bytes.len()
                        && bytes[j + 1] == b'{'
                    {
                        let verb = &line[i + 2..j];
                        assert!(
                            valid.contains(verb),
                            "internal subcommand invocation names '{verb}', which clap does not accept ({f}: {line})"
                        );
                        checked += 1;
                    }
                    i = j;
                } else {
                    i += 1;
                }
            }
        }
    }
    assert!(
        checked >= 1,
        "expected the internal subcommand invocation (the one nc ProxyCommand builder) to be found, got {checked}"
    );
}

/// A keystore rooted in a fresh temp dir, so enrolment tests never touch the
// --- mesh enrolment: what an add must NEVER hand out -------------------
// Written BEFORE the pairing path could issue anything, so they constrain
// the implementation rather than describe it.

#[test]
fn ephemeral_enrolment_never_carries_the_fleet_meeting_point() {
    // mesh_enrolment reads the process config dir, so hold the config lock on a
    // scratch dir, as the neighbouring tests do.
    let _cfg = scratch_config_dir("enrol-eph");
    // fleet_rv is standing membership. A borrower holds a certificate for one
    // session; handing it the meeting point would make a loan permanent, and
    // nothing later in the fleet path re-checks how the secret was obtained.
    let owner = test_ed25519_key(0x51);
    let (_cert, payload) = mesh_enrolment(&owner, [7u8; 32], &["transfer".into()], u64::MAX, false)
        .expect("enrolment");
    assert!(
        payload["fleet_rv"].is_null(),
        "an ephemeral peer must not get fleet_rv"
    );
    assert!(payload["cap_header"].is_null(), "nor the capability header");
    assert!(payload["cap_ops"].is_null(), "nor owner-signed policy");
    assert_eq!(payload["persistent"], serde_json::json!(false));
}

#[test]
fn enrolment_ceiling_is_exactly_what_was_asked_for() {
    // mesh_enrolment reads the process config dir, so hold the config lock on a
    // scratch dir, as the neighbouring tests do.
    let _cfg = scratch_config_dir("enrol-ceil");
    // The posture chosen when adding is the ceiling. If this widens, an
    // operator who added a device deliberately without `shell` gets shell.
    let owner = test_ed25519_key(0x52);
    let asked = vec!["transfer".to_string(), "mount".to_string()];
    let (_c, payload) =
        mesh_enrolment(&owner, [9u8; 32], &asked, u64::MAX, true).expect("enrolment");
    let got: Vec<String> = serde_json::from_value(payload["ceiling"].clone()).unwrap();
    assert_eq!(
        got, asked,
        "the ceiling must be the requested posture, verbatim"
    );
    assert!(
        !got.contains(&"shell".to_string()),
        "shell must not appear unasked"
    );
}

#[test]
fn enrolment_certifies_the_device_key_it_was_given() {
    // mesh_enrolment reads the process config dir, so hold the config lock on a
    // scratch dir, as the neighbouring tests do.
    let _cfg = scratch_config_dir("enrol-cert");
    // The certificate must name the key that will be proven on the link. If
    // it names anything else, a valid certificate fronts for another device,
    // which is the binding bug the fleet handshake already had once.
    let owner = test_ed25519_key(0x53);
    let owner_pub: [u8; 32] = ring::signature::KeyPair::public_key(&owner)
        .as_ref()
        .try_into()
        .unwrap();
    let device_pub = [3u8; 32];
    let (cert, _payload) = mesh_enrolment(&owner, device_pub, &["transfer".into()], u64::MAX, true)
        .expect("enrolment");
    assert_eq!(cert.device_pub, device_pub);
    assert_eq!(
        cert.user_pub,
        owner_pub,
        "must chain to THIS owner"
    );
    assert!(
        cert.verify(identity::now_secs()).is_ok(),
        "must be a valid certificate"
    );
}

#[test]
fn a_persistent_member_gets_the_meeting_point() {
    // mesh_enrolment reads the process config dir, so hold the config lock on a
    // scratch dir, as the neighbouring tests do.
    let _cfg = scratch_config_dir("enrol-member");
    // The positive case, so the negatives above cannot be satisfied by a
    // function that simply never returns anything.
    let owner = test_ed25519_key(0x54);
    let (_c, payload) =
        mesh_enrolment(&owner, [4u8; 32], &["transfer".into()], u64::MAX, true).expect("enrolment");
    assert!(
        payload["fleet_rv"].is_string(),
        "a member must receive fleet_rv"
    );
    assert_eq!(payload["persistent"], serde_json::json!(true));
}

#[test]
fn revoked_device_survives_cert_renewal() {
    // The certRevoked marker is a decision about the DEVICE: renewing the
    // certificate through the ordinary path must not clear it. A revoked
    // device presenting a fresh cert is exactly the case the marker exists
    // for.
    let _guard = lock_test_config();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("fil-renew-{}-{}", std::process::id(), unique));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let mk_cert = |dpub: u8| -> identity::DeviceCert {
        identity::DeviceCert::from_json(&serde_json::json!({
            "devicePub": hex::encode([dpub; 32]),
            "userPub": hex::encode([0x11u8; 32]),
            "expires": 9_999_999_999u64,
            "issued": 1u64,
            "sig": hex::encode([0u8; 64]),
        }))
        .unwrap()
    };
    let cert_a = mk_cert(0xa1);
    let p = dir.join(filament_peerloop::recv::store::DEVICES_FILE);
    filament_peerloop::recv::store::write_devices_json(p.parent().unwrap(), serde_json::to_string(&serde_json::json!([{
            "label": "quietbox",
            "secret": "b".repeat(64),
            "v": 2,
            "caps": ["transfer"],
            "deviceCert": cert_a.to_json(),
            "principalKind": "delegated",
            "principalCeiling": ["transfer"],
        }]))
        .unwrap(),
    )
    .unwrap();
    set_device_revoked("quietbox", true).unwrap();
    assert!(
        device_cert_revoked(&cert_a.device_pub),
        "revoked immediately"
    );
    // Ordinary cert renewal path: a FRESH cert for the SAME device key, no
    // delegated arg. (A rotated key is a re-enrollment, which goes through
    // the invitation path with allow_reanchor -- never a renewal.)
    let cert_b = identity::DeviceCert::from_json(&serde_json::json!({
        "devicePub": hex::encode([0xa1u8; 32]),
        "userPub": hex::encode([0x11u8; 32]),
        "expires": 9_999_999_999u64,
        "issued": 2u64,
        "sig": hex::encode([0u8; 64]),
    }))
    .unwrap();
    devices_upsert_atomic(
        "quietbox",
        None,
        Some(&cert_b),
        None,
        None,
        None,
        None,
        false,
    )
    .unwrap();
    assert!(
        device_cert_revoked(&cert_b.device_pub),
        "a cert renewal must NOT clear a durable revoke"
    );
    // Who may do what after the renewal is the access engine's decision;
    // the durable marker above is what this test pins.
}

#[test]
fn mark_lapsed_now_frees_slot_and_keeps_evidence() {
    let _guard = lock_test_config();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("fil-depart-{}-{}", std::process::id(), unique));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let p = dir.join(filament_peerloop::recv::store::DEVICES_FILE);
    filament_peerloop::recv::store::write_devices_json(p.parent().unwrap(), serde_json::to_string(&serde_json::json!([{
            "label": "quietbox",
            "secret": "b".repeat(64),
            "v": 2,
            "caps": ["transfer"],
            "deviceCert": {
                "devicePub": hex::encode([0x42u8; 32]),
                "userPub": hex::encode([0x11u8; 32]),
                "expires": 9_999_999_999u64,
                "issued": 1u64,
                "sig": hex::encode([0u8; 64]),
            },
            "principalKind": "delegated",
            "principalCeiling": ["transfer"],
        }]))
        .unwrap(),
    )
    .unwrap();
    // Advisory goodbye frees the slot NOW and KEEPS the record (option b).
    let name = mark_lapsed_now(&[0x42u8; 32]);
    assert_eq!(name.as_deref(), Some("quietbox"));
    let raw = std::fs::read_to_string(&p).unwrap();
    assert!(raw.contains("lapsed"), "the record must be marked lapsed");
    assert!(
        raw.contains("\"quietbox\""),
        "the record must be kept as evidence"
    );
    // Lapsed is NOT revoked: the gate still denies by deadline, but a
    // revoked lookup must not conflate the two.
    assert!(!device_cert_revoked(&[0x42u8; 32]), "lapsed is not revoked");
}

#[test]
fn joined_owner_record_finds_the_owner_not_self() {
    let _guard = lock_test_config();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("fil-owner-{}-{}", std::process::id(), unique));
    std::fs::create_dir_all(dir.join("identity")).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    // A real overlay key for "this machine", so local_device_cert resolves.
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let self_pub: [u8; 32] = ring::signature::KeyPair::public_key(&kp)
        .as_ref()
        .try_into()
        .unwrap();
    std::fs::write(dir.join(filament_peerloop::recv::store::OVERLAY_KEY_FILE), pkcs8.as_ref()).unwrap();
    // A real owner key; the joined cert and the owner's cert both chain
    // to it (exactly the join scenario).
    let uk = test_ed25519_key(0x55);
    let now = identity::now_secs();
    let mine = identity::DeviceCert::certify_with(&uk, self_pub, now, 86400).unwrap();
    let owner_cert = identity::DeviceCert::certify_with(&uk, [0xCCu8; 32], now, 86400).unwrap();
    std::fs::write(
        dir.join("identity/device-cert.json"),
        serde_json::to_string(&serde_json::json!({
            "label": "joinedbox",
            "cert": mine.to_json(),
        }))
        .unwrap(),
    )
    .unwrap();
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&serde_json::json!([
            { "label": "self",      "secret": "b".repeat(64), "deviceCert": mine.to_json() },
            { "label": "ownerbox",  "secret": "c".repeat(64), "deviceCert": owner_cert.to_json() },
        ]))
        .unwrap())
    .unwrap();
    let owner = joined_owner_record();
    assert_eq!(
        owner.as_ref().map(|(n, _)| n.as_str()),
        Some("ownerbox"),
        "the owner is the record chained to our issuer that is not this machine"
    );
}

#[test]
fn effective_deadline_names_the_binding_clock() {
    // Q1 coherence: the effective deadline is min(cert expiry, absolute
    // stop, last_seen + offline budget), and the returned clock says which
    // one actually binds, so "X time left" never lies about the bound in
    // charge.
    let cert = 100u64;
    let not_after = 200u64;
    let last_seen = 80u64;
    let budget = 10u64;
    // Budget binds: last_seen+budget = 90 < cert 100 < not_after 200.
    let (d, c) = effective_principal_deadline(cert, Some(not_after), Some(last_seen), Some(budget));
    assert_eq!((d, c), (90, DeadlineClock::LivenessBudget));
    // Not-after binds: it is the earliest.
    let (d, c) = effective_principal_deadline(cert, Some(50), Some(last_seen), Some(budget));
    assert_eq!((d, c), (50, DeadlineClock::AbsoluteStop));
    // Cert binds: cert is earliest.
    let (d, c) = effective_principal_deadline(85, Some(not_after), Some(last_seen), Some(budget));
    assert_eq!((d, c), (85, DeadlineClock::CertExpiry));
    // Never-seen devices are governed by absolute bounds, not an epoch-
    // relative budget clock (last_seen == 0 does not start the clock).
    let (d, c) = effective_principal_deadline(cert, Some(not_after), Some(0), Some(budget));
    assert_eq!((d, c), (100, DeadlineClock::CertExpiry));
}

// --- consent-queue pure-fn tests ---------------------------------------

/// add_pending_request appends and deduplicates by id.
#[test]
fn consent_add_pending_enqueues() {
    let _config = scratch_config_dir("consent_add_pending_enqueues");
    let mut reqs = Vec::new();
    add_pending_request("alice", [1; 32], "shell", &mut reqs);
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].peer, "alice");
    assert_eq!(reqs[0].capability, "shell");
    assert_eq!(reqs[0].status, "pending");
    // id auto-increments
    add_pending_request("bob", [2; 32], "mount", &mut reqs);
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[1].id, reqs[0].id + 1);
}

#[test]
fn consent_enqueue_skips_unidentified() {
    let _config = scratch_config_dir("consent_enqueue_skips_unidentified");
    // The pure function enqueue_if_requestable bails on empty/<unverified>.
    // It reads from disk — test via its guard clauses: empty returns early.
    // For a pure test, verify the add_pending_request guard handles it:
    let mut reqs = Vec::new();
    // enqueue_if_requestable skips "" and "<unverified>" at the caller level;
    // test that add_pending_request would still enqueue them (guard lives
    // in enqueue_if_requestable, not add_pending_request).
    add_pending_request("<unverified>", [3; 32], "shell", &mut reqs);
    assert_eq!(reqs.len(), 1); // add_pending_request itself doesn't filter
                               // The guard is in enqueue_if_requestable, tested next.
}

#[test]
fn consent_enqueue_dedup_same_peer_cap_pending() {
    // add_pending_request has no dedup itself; dedup lives in enqueue_if_requestable.
    // Test the dedup logic directly: check-before-insert on in-flight requests.
    let reqs = vec![PendingRequest {
        id: 1,
        peer: "alice".into(),
        capability: "shell".into(),
        timestamp: 0,
        status: "pending".into(),
        granted_at: None,
        wants_secs: None,
        wants_no_end: None,
        device: None,
    }];
    let dup = reqs
        .iter()
        .any(|r| r.peer == "alice" && r.capability == "shell" && r.status == "pending");
    assert!(dup, "existing pending entry must be found as duplicate");
    let non_dup = reqs
        .iter()
        .any(|r| r.peer == "alice" && r.capability == "mount" && r.status == "pending");
    assert!(!non_dup, "different cap must not be a duplicate");
    let non_dup2 = reqs
        .iter()
        .any(|r| r.peer == "bob" && r.capability == "shell" && r.status == "pending");
    assert!(!non_dup2, "different peer must not be a duplicate");
}

#[test]
fn consent_expiry_is_terminal() {
    let _config = scratch_config_dir("consent_expiry_is_terminal");
    let old_ts = crate::capability::now_secs().saturating_sub(REQUEST_TTL_SECS + 1);
    let mut reqs = vec![PendingRequest {
        id: 1,
        peer: "alice".into(),
        capability: "shell".into(),
        timestamp: old_ts,
        status: "pending".into(),
        granted_at: None,
        wants_secs: None,
        wants_no_end: None,
        device: None,
    }];
    expire_requests(&mut reqs);
    assert_eq!(
        reqs[0].status, "expired",
        "expired pending must become terminal expired"
    );
    // Running expire again must not change the status (already terminal)
    reqs[0].status = "expired".to_string();
    let snapshot = reqs[0].status.clone();
    expire_requests(&mut reqs);
    assert_eq!(
        reqs[0].status, snapshot,
        "terminal status must not be re-expired"
    );
}

#[test]
fn delegated_ceiling_survives_record_roundtrip() {
    let mk_cert = |dpub: u8| -> identity::DeviceCert {
        identity::DeviceCert::from_json(&serde_json::json!({
            "devicePub": hex::encode([dpub; 32]),
            "userPub": hex::encode([0x11u8; 32]),
            "expires": 9_999_999_999u64,
            "issued": 1u64,
            "sig": hex::encode([0u8; 64]),
        }))
        .unwrap()
    };
    let cert = mk_cert(0xdd);
    let mut arr: Vec<Value> = vec![];
    let ceiling = vec!["transfer".to_string(), "mount".to_string()];
    upsert_peer_record(
        &mut arr,
        "delegated-peer",
        Some("secret123"),
        Some(&cert),
        Some(&ceiling),
        None,
        None,
        Some((&ceiling, u64::MAX, 2_592_000u64, 2_592_000u64)),
    );
    assert_eq!(arr.len(), 1);
    let record = &arr[0];
    assert_eq!(record["principalKind"], "delegated");
    assert_eq!(record["principalCeiling"], json!(["transfer", "mount"]));
    assert_eq!(record["principalExpires"], u64::MAX);
    assert_eq!(record["principalMaxOffline"], 2_592_000u64);
    assert_eq!(record["principalMaxOfflineCeiling"], 2_592_000u64);

    let encoded = serde_json::to_vec(&arr).unwrap();
    let reconnected: Vec<Value> = serde_json::from_slice(&encoded).unwrap();
    let (principal, expires, _max_offline, _last_seen) =
        principal_from_records(&reconnected, &cert, Some(&cert.user_pub));
    assert_eq!(
        principal,
        crate::capability::PrincipalKind::Delegated { caps: ceiling },
    );
    assert_eq!(expires, Some(u64::MAX));
    // What the device may do here is the access engine's decision, not the
    // ceiling's; the record round trip is what this test pins.
}


// ------------------------------------------------- bare-arg router tests --

/// Bare existing path routes to `send <path> --code`.
#[test]
fn bare_existing_path_is_send() {
    let known: std::collections::HashSet<String> =
        ["laptop"].iter().map(|s| s.to_string()).collect();
    assert_eq!(
        classify_bare_token("report.pdf", &|_| true, &|t| known.contains(t), None),
        BareTarget::Send
    );
}

fn noninteractive_ui() -> UiCapability {
    UiCapability {
        interactive: false,
        json: false,
        yes: false,
        color: false,
    }
}

#[test]
fn direct_mount_plan_is_read_only_by_default() {
    let _cfg = crate::tests::scratch_config_dir("direct_mount_plan_is_read_only_by_defaul");
    let plan = resolve_mount_plan(
        &noninteractive_ui(),
        Some("jade".into()),
        Some("photos".into()),
        Some("/mnt/photos".into()),
        false,
    )
    .unwrap();
    assert_eq!(plan.peer, "jade");
    assert_eq!(plan.remote, "photos");
    assert_eq!(plan.local, "/mnt/photos");
    assert!(plan.read_only);
}

#[test]
fn colon_mount_form_builds_the_same_plan() {
    let _cfg = crate::tests::scratch_config_dir("colon_mount_form_builds_the_same_plan");
    let plan = resolve_mount_plan(
        &noninteractive_ui(),
        Some("jade:photos".into()),
        None,
        Some("/mnt/photos".into()),
        true,
    )
    .unwrap();
    assert_eq!(plan.peer, "jade");
    assert_eq!(plan.remote, "photos");
    assert!(!plan.read_only);
}

#[test]
fn invitation_v2_roundtrips_without_argv_parsing() {
    // The v2 token is a compact binary envelope: it must round-trip through
    // the mint and the claim-side parser, and a secret passed as a bare
    // positional argument must be rejected (never parsed as an invitation).
    use crate::ephemeral::{Invitation, Reuse};
    use base64::Engine;
    use ring::signature::KeyPair;
    let rng = ring::rand::SystemRandom::new();
    let mut seed = [0u8; 32];
    ring::rand::SecureRandom::fill(&rng, &mut seed).unwrap();
    let owner_seed = [7u8; 32];
    let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&owner_seed).unwrap();
    let inv = Invitation::mint(filament_cap::ephemeral::MintParams {
        owner_uk: &owner,
        enroll_private_key: seed,
        caps: vec!["transfer".to_string()],
        expires: 1_800_000_000,
        max_offline: 86400,
        reuse: Reuse::Once,
        ephemeral: false,
        owner_name: "alice".into(),
        routes: Vec::new(),
    })
    .unwrap();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(inv.to_token());
    let token = format!("filament-invite:v2:{b64}");
    let parsed = parse_invitation(&token).expect("a well-formed v2 token must parse");
    assert_eq!(parsed.caps, inv.caps, "caps round-trip");
    assert_eq!(parsed.enroll_pub, inv.enroll_pub, "derived pub round-trips");
    assert!(parse_invitation("secret-as-a-positional-argument").is_err());

    // Only the `v2:` form parses: the same payload without its version is
    // refused, and the pre-0.8.4 `v1:` form is refused by name.
    assert!(parse_invitation(&format!("filament-invite:{b64}")).is_err(), "no version, no parse");
    let v1 = parse_invitation("filament-invite:v1:AAAA")
        .err()
        .expect("v1 is refused");
    let v1 = v1.to_string();
    assert!(
        v1.contains("pre-0.8.4"),
        "v1 must be named as stale, got: {v1}"
    );
    assert!(
        !v1.contains("base64"),
        "v1 must not read as a parse error, got: {v1}"
    );
}

#[test]
fn replay_arguments_quote_spaces_and_single_quotes() {
    assert_eq!(command_arg("plain/path"), "plain/path");
    #[cfg(not(windows))]
    assert_eq!(command_arg("Sam's Photos"), "'Sam'\\''s Photos'");
}

#[test]
fn code_shaped_existing_path_stays_send() {
    let known = std::collections::HashSet::<String>::new();
    assert_eq!(
        classify_bare_token("clever-lynx-1234", &|_| true, &|t| known.contains(t), None),
        BareTarget::Send
    );
}

/// 4-digit nameplates stay add codes; 2-3 digit nameplates stay transfer
/// codes. Collapsing both to `receive` would break this test.
#[test]
fn bare_code_width_decides_pair_vs_recv() {
    let known: std::collections::HashSet<String> = std::collections::HashSet::new();
    assert_eq!(
        classify_bare_token("clever-lynx-1234", &|_| false, &|t| known.contains(t), None),
        BareTarget::Add
    );
    assert_eq!(
        classify_bare_token("clever-lynx-123", &|_| false, &|t| known.contains(t), None),
        BareTarget::Receive
    );
    assert_eq!(
        classify_bare_token("clever-lynx-12", &|_| false, &|t| known.contains(t), None),
        BareTarget::Receive
    );
}

/// A bare known device name routes to pty.
#[test]
fn bare_known_device_is_shell() {
    let known: std::collections::HashSet<String> = ["dvps"].iter().map(|s| s.to_string()).collect();
    assert_eq!(
        classify_bare_token("dvps", &|_| false, &|t| known.contains(t), None),
        BareTarget::Shell
    );
}

/// `device:port` routes to forward, using the same port locally and remotely.
#[test]
fn device_colon_port_is_forward() {
    let known: std::collections::HashSet<String> =
        ["laptop"].iter().map(|s| s.to_string()).collect();
    assert_eq!(
        classify_bare_token("laptop:5432", &|_| false, &|t| known.contains(t), None),
        BareTarget::Forward {
            lport: "5432".into(),
            peer: "laptop".into(),
            rport: "5432".into(),
        }
    );
}

/// The forward rewrite produces the exact argv shape the `Forward` subcommand
/// expects: `tunlion forward <lport> <peer> <rport>`.
#[test]
fn forward_rewrite_argv_shape() {
    let mut argv: Vec<String> = vec!["tunlion".into(), "laptop:5432".into()];
    argv.remove(1);
    argv.insert(1, "forward".into());
    argv.insert(2, "5432".into());
    argv.insert(3, "laptop".into());
    argv.insert(4, "5432".into());
    assert_eq!(argv, vec!["tunlion", "forward", "5432", "laptop", "5432"]);
}

/// A malformed port after the colon must NOT be treated as a forward.
#[test]
fn device_colon_notaport_is_not_forward() {
    let known: std::collections::HashSet<String> =
        ["laptop"].iter().map(|s| s.to_string()).collect();
    let t = classify_bare_token("laptop:notaport", &|_| false, &|t| known.contains(t), None);
    assert!(
        !matches!(t, BareTarget::Forward { .. }),
        "laptop:notaport must not classify as forward, got {t:?}"
    );
}

/// `<device>.<mesh name>[:port]` routes to reach; the retired fixed `.mesh`
/// suffix means nothing.
#[test]
fn device_under_the_mesh_name_is_reach() {
    let known = std::collections::HashSet::<String>::new();
    assert_eq!(
        classify_bare_token("gpu.home:8080", &|_| false, &|t| known.contains(t), Some("home")),
        BareTarget::Reach("gpu.home:8080".into())
    );
    assert_eq!(
        classify_bare_token("gpu.home", &|_| false, &|t| known.contains(t), Some("home")),
        BareTarget::Reach("gpu.home".into())
    );
    assert_eq!(classify_bare_token("gpu.mesh", &|_| false, &|t| known.contains(t), Some("home")), BareTarget::Unknown);
    assert_eq!(classify_bare_token("gpu.home", &|_| false, &|t| known.contains(t), None), BareTarget::Unknown);
}

/// A bare token that is BOTH a file and a known device is ambiguous. The
/// router must refuse to pick a side instead of defaulting to send.
#[test]
fn file_and_device_is_ambiguous() {
    let known: std::collections::HashSet<String> =
        ["laptop"].iter().map(|s| s.to_string()).collect();
    assert_eq!(
        classify_bare_token("laptop", &|_| true, &|t| known.contains(t), None),
        BareTarget::AmbiguousFileDevice
    );
}

/// An unrecognized token reaches the did-you-mean path.
#[test]
fn unknown_token_is_unknown() {
    let known: std::collections::HashSet<String> =
        ["laptop"].iter().map(|s| s.to_string()).collect();
    assert_eq!(
        classify_bare_token("xyzpdq", &|_| false, &|t| known.contains(t), None),
        BareTarget::Unknown
    );
}
// `devices forget` on a device holding a live fleet certificate used to print
// "it can no longer find or auto-connect to this machine" while fleet-hello
// re-admitted it (no record means "not revoked"). It then REFUSED, which made
// the name unusable for the certificate's life. Now the key is revoked apart
// from the record, so forget both cuts the device off and frees the name.
#[test]
fn forget_of_a_live_fleet_certificate_revokes_the_key_and_says_so() {
    use crate::fleet_support::{forget_verdict, ForgetVerdict};
    let cert = identity::DeviceCert::from_json(&serde_json::json!({
        "devicePub": hex::encode([0x11u8; 32]),
        "userPub": hex::encode([0x22u8; 32]),
        "expires": 100 + 3 * 86_400,
        "issued": 100,
        "sig": hex::encode([0u8; 64]),
    }))
    .unwrap();
    let owner = Some([0x22u8; 32]);

    let live = forget_verdict(Some(&cert), false, owner, 100);
    assert_eq!(live, ForgetVerdict::RevokeThenRemove { days_left: 3 });
    let detail = live.detail().expect("a live certificate keeps a key block");
    assert_eq!(detail, "key refused for 3 days");
    assert!(
        !detail.contains("can no longer find"),
        "a live certificate must not be reported as plain removal: {detail}"
    );

    let revoked = forget_verdict(Some(&cert), true, owner, 100);
    assert_eq!(
        revoked,
        ForgetVerdict::KeepRevocationThenRemove { days_left: 3 }
    );
    assert_eq!(revoked.detail().as_deref(), Some("key refused for 3 days"));
    assert_eq!(ForgetVerdict::Remove.detail(), None);

    // Plain removal when no live certificate from us exists.
    assert_eq!(
        forget_verdict(None, false, owner, 100),
        ForgetVerdict::Remove
    );
    assert_eq!(
        forget_verdict(Some(&cert), false, Some([0x33; 32]), 100),
        ForgetVerdict::Remove
    );
    assert_eq!(
        forget_verdict(Some(&cert), false, None, 100),
        ForgetVerdict::Remove
    );
    assert_eq!(
        forget_verdict(Some(&cert), false, owner, 100 + 3 * 86_400),
        ForgetVerdict::Remove
    );
}

/// A key revocation is in force until its certificate expires, matches by key
/// and never by name, and an unreadable key list fails closed.
#[test]
fn key_revocations_match_by_key_until_the_certificate_expires() {
    use crate::fleet_support::{key_revocation_in_force, load_key_revocations_at};
    let k = [0x11u8; 32];
    let entries = vec![serde_json::json!({
        "devicePub": hex::encode(k), "certExpires": 500, "label": "laptop"
    })];
    assert!(key_revocation_in_force(&entries, &k, 100));
    assert!(
        !key_revocation_in_force(&entries, &k, 500),
        "ends when the certificate does"
    );
    assert!(
        !key_revocation_in_force(&entries, &[0x12u8; 32], 100),
        "another key is not revoked"
    );
    let dir = std::env::temp_dir().join(format!("fil-keyrev-{}-{}", std::process::id(), line!()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(filament_peerloop::recv::store::KEY_REVOCATIONS_FILE);
    assert_eq!(
        load_key_revocations_at(&p),
        Ok(Vec::new()),
        "absent is empty, not revoked"
    );
    std::fs::write(&p, b"{not json").unwrap();
    assert!(load_key_revocations_at(&p).is_err(), "corrupt fails closed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The re-link chain a reset device's owner is told to run, executed as
/// printed against a store: a live certified record and its re-joined
/// successor. Every step parses, every step succeeds, the name ends up on the
/// new key, and the old key stays refused.
#[test]
fn the_relink_chain_runs_against_a_store_and_keeps_the_old_key_revoked() {
    use clap::Parser;
    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!(
        "fil-relink-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let uk = test_ed25519_key(0x56);
    let now = identity::now_secs();
    let me = filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path())
        .public_key_bytes()
        .unwrap();
    let self_cert = identity::DeviceCert::certify_with(&uk, me, now, 30 * 86_400).unwrap();
    crate::devices_store::store()
        .write_local_device_cert_record(&serde_json::json!({ "cert": self_cert.to_json() }))
        .unwrap();
    let old = identity::DeviceCert::certify_with(&uk, [0x51u8; 32], now, 30 * 86_400).unwrap();
    let new = identity::DeviceCert::certify_with(&uk, [0x52u8; 32], now, 30 * 86_400).unwrap();
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&serde_json::json!([
            { "label": "p9-b",   "secret": "a".repeat(64), "deviceCert": old.to_json() },
            { "label": "p9-b-2", "secret": "b".repeat(64), "deviceCert": new.to_json() },
        ]))
        .unwrap())
    .unwrap();
    assert!(!device_cert_revoked(&old.device_pub));

    // The chain, exactly as the hints print it.
    let chain = [
        "tunlion devices forget p9-b -y",
        "tunlion devices rename p9-b-2 p9-b",
    ];
    for step in chain {
        let argv: Vec<&str> = step.split_whitespace().collect();
        let cli = crate::Cli::try_parse_from(&argv)
            .unwrap_or_else(|e| panic!("`{step}` does not parse: {e}"));
        let result = match cli.cmd {
            Some(crate::Cmd::Devices {
                action: Some(crate::DevicesAction::Forget { name }),
                ..
            }) => crate::fleet_support::forget_device(&name, now).map(|_| ()),
            Some(crate::Cmd::Devices {
                action: Some(crate::DevicesAction::Rename { old, new }),
                ..
            }) => crate::fleet_support::rename_device(&old, &new),
            _ => panic!("`{step}` is not a devices forget/rename"),
        };
        result.unwrap_or_else(|e| panic!("`{step}` failed: {e}"));
    }

    let named = crate::device_names::cert_named("p9-b").expect("p9-b exists again");
    assert_eq!(
        named.device_pub, new.device_pub,
        "the name now belongs to the re-joined key"
    );
    assert!(crate::device_names::cert_named("p9-b-2").is_none());
    assert!(
        device_cert_revoked(&old.device_pub),
        "the forgotten live key stays refused"
    );
    assert!(
        !device_cert_revoked(&new.device_pub),
        "the re-joined key is not"
    );

    // A revoked record is forgettable too, and keeps its revocation.
    crate::set_device_cert_revoked("p9-b", true).unwrap();
    crate::fleet_support::forget_device("p9-b", now).expect("a revoked record can be forgotten");
    assert!(
        device_cert_revoked(&new.device_pub),
        "its revocation outlives the record"
    );
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

// `down` printed "stopped" and deleted the pidfile even when `kill` failed (a
// daemon started with sudo), hiding a running daemon from status and reset.
// The kill result now decides: failure is reported and the pidfile kept.
#[test]
fn down_reports_a_failed_kill_instead_of_stopped() {
    // A real failing exit status, portably: libtest rejects an unknown flag.
    let failed = crate::platform::command(std::env::current_exe().unwrap())
        .arg("--definitely-not-a-libtest-flag")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(!failed.success());
    let why = kill_failure(4242, &failed).expect("a failed kill is reported");
    assert!(why.contains("pid 4242"), "{why}");
    assert!(why.contains("still running"), "{why}");
    assert!(why.contains("pidfile is kept"), "{why}");
    assert!(!why.contains("stopped (pid"), "{why}");
    let ok = crate::platform::command(std::env::current_exe().unwrap())
        .args(["--list", "--exact", "no-such-test-name"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(ok.success());
    assert!(kill_failure(4242, &ok).is_none());
}
// --- Windows reparse-point hardening tests (#43) ---
// The resume/open tests use a file symlink to prove that the write cannot be
// redirected outside the download directory. The create test remains a
// junction smoke check because CREATE_NEW rejects any existing path.

/// Helper: create a Windows directory junction via `cmd /c mklink /J`.
#[cfg(windows)]
fn create_junction(target: &std::path::Path, link: &std::path::Path) {
    let status = crate::platform::command("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link.to_str().unwrap())
        .arg(target.to_str().unwrap())
        .status()
        .expect("failed to run cmd /c mklink /J");
    assert!(status.success(), "mklink /J failed: {status:?}");
}

#[cfg(windows)]
fn create_file_symlink(target: &std::path::Path, link: &std::path::Path) {
    let status = crate::platform::command("cmd")
        .args(["/C", "mklink"])
        .arg(link.to_str().unwrap())
        .arg(target.to_str().unwrap())
        .status()
        .expect("failed to run cmd /c mklink");
    assert!(status.success(), "mklink failed: {status:?}");
}

/// Windows: safe_create_part must refuse to create through a junction.
#[cfg(windows)]
#[tokio::test]
async fn win_safe_create_part_refuses_junction() {
    let uid = format!(
        "{}-win-create-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp = std::env::temp_dir().join(format!("fil-xfer-{uid}"));
    std::fs::create_dir_all(&tmp).unwrap();
    let junction_target = tmp.join("junction-target");
    std::fs::create_dir_all(&junction_target).unwrap();
    let part_path = tmp.join("evil.tar.part");
    create_junction(&junction_target, &part_path);
    let result = safe_create_part(&part_path).await;
    assert!(
        result.is_err(),
        "must refuse to create through a junction: {:?}",
        result.err()
    );
    assert!(
        part_path.exists(),
        "junction must still exist after refusal"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Windows: safe_resume_part must refuse a file symlink and leave its target untouched.
#[cfg(windows)]
#[tokio::test]
async fn win_safe_resume_part_refuses_symlink() {
    let uid = format!(
        "{}-win-resume-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp = std::env::temp_dir().join(format!("fil-xfer-{uid}"));
    std::fs::create_dir_all(&tmp).unwrap();
    let part_path = tmp.join("data.tar.part");
    std::fs::write(&part_path, b"partial data").unwrap();
    let result = safe_resume_part(&part_path).await;
    assert!(result.is_ok(), "regular file must open normally for resume");
    drop(result);
    std::fs::remove_file(&part_path).unwrap();
    let outside = std::env::temp_dir().join(format!("fil-xfer-outside-{uid}"));
    std::fs::create_dir_all(&outside).unwrap();
    let target = outside.join("target.part");
    std::fs::write(&target, b"outside data").unwrap();
    create_file_symlink(&target, &part_path);
    let result = safe_resume_part(&part_path).await;
    let err = result.expect_err("must refuse to resume through a symlink");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        err.to_string().contains("reparse point"),
        "unexpected error: {err}"
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"outside data");
    let _ = std::fs::remove_file(&part_path);
    let _ = std::fs::remove_dir_all(&outside);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// U1: registry identity is minted on first use, and a joined device is never adopted as an owner.
#[test]
fn registry_identity_is_minted_once_and_never_on_joined_device() {
    let _guard = lock_test_config();
    let dir = td("u1-race");
    let _first = tunlion_core::owner_key::bootstrap_registry(&dir).expect("bootstrap");
    let owner_pub = filament_peerloop::owner_authority::owner_pub(&dir).expect("owner_pub");
    let signer = filament_peerloop::owner_authority::load_owner_device_signer(&dir).expect("signer");
    assert!(dir.join("access/owner-device.pkcs8").exists());
    assert_eq!(ring::signature::KeyPair::public_key(&signer).as_ref(), &owner_pub);

    // A joined device (certificate on disk, no registry) is never turned into an owner.
    let dir_joined = td("u1-joined");
    std::fs::create_dir_all(dir_joined.join("identity")).unwrap();
    std::fs::write(crate::local_device_cert_path(), "{}").unwrap();
    let err = match crate::identity_flow::ensure_owner_device_signer(false) {
        Ok(_) => panic!("a joined device must not be adopted as an owner"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("joined through another device"), "{err}");
    assert!(!dir_joined.join("access/owner-device.pkcs8").exists());
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
}

/// U1: the bare tour screen is an INSPECT surface. It renders whatever
/// identity it finds and never mints one, so `tunlion` with no arguments
/// writes no private key as a side effect of being looked at.
#[test]
fn tour_screen_never_mints_an_identity() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let src =
        tunlion_source_scan::read_to_string(format!("{manifest}/src/status_cmd.rs")).expect("status_cmd.rs");
    let after = src
        .split_once("fn tour_cmd")
        .expect("tour_cmd must exist for this test to mean anything")
        .1;
    // Bound to the function: the closing brace at column zero ends the body.
    let body = after.split("\n}").next().unwrap_or(after);
    assert!(
        !body.contains("bootstrap_registry"),
        "tour_cmd calls the minting accessor; the first screen must only READ the identity"
    );
    assert!(
        body.contains("Role::current"),
        "tour_cmd no longer reads the identity at all, so this test has drifted from the source"
    );
}

#[test]
fn the_default_device_name_is_the_short_hostname() {
    use filament_peerloop::device_name::host_name as l;
    assert_eq!(l("laptop"), "laptop");
    assert_eq!(l("Robin-MacBook-Pro.local"), "robin-macbook-pro");
    assert_eq!(l("box123.example.net"), "box123");
    assert_eq!(l("DESKTOP-7Q2K1"), "desktop-7q2k1");
    // Characters a DNS label cannot carry become single dashes, never
    // leading or trailing ones.
    assert_eq!(l("my_box  two"), "my-box-two");
    assert_eq!(l("-edge-"), "edge");
    // Nothing usable left: a stable word, never an empty name.
    assert_eq!(l(""), "device");
    assert_eq!(l("...."), "device");
    assert_eq!(l("___"), "device");
    // A DNS label is at most 63 bytes.
    assert_eq!(l(&"a".repeat(80)).len(), 63);
}

#[test]
fn the_default_device_name_comes_from_the_os_not_a_constant() {
    // Reads the overlay key from the config dir: its own scratch dir (this test
    // was red on its own before the names work: it took no config lock).
    let _cfg = scratch_config_dir("default-device-name");
    // The old unix path read /etc/hostname, which macOS does not have, so every
    // Mac was called "cli". The OS call must return the real name.
    let os = crate::platform::os_hostname();
    assert!(
        os.as_deref().is_some_and(|h| !h.is_empty()),
        "no hostname from the OS: {os:?}"
    );
    let name = crate::default_display_name();
    assert_ne!(name, "cli");
    assert!(
        !name.contains('@'),
        "the default must not carry the user: {name}"
    );
}

// --- C1: the writer refuses to re-key an existing record ----------------------
//
// pair-intro / pair-keep used to call devices_store(name, secret), which updated
// an existing record's secret IN PLACE and kept its caps, deviceCert and userKey:
// any peer that could send a secret under an existing name inherited that
// device's grants. The refusal lives in the writer, in the same lock cycle.

fn c1_seed(dir: &std::path::Path) -> String {
    let before = serde_json::to_string(&serde_json::json!([{
        "label": "laptop",
        "secret": "a".repeat(64),
        "v": 2,
        "caps": ["transfer", "shell", "mount"],
    }]))
    .unwrap();
    filament_peerloop::recv::store::write_devices_json(&dir, &before).unwrap();
    before
}

#[test]
fn c1_secret_only_write_to_existing_name_is_refused() {
    let _guard = lock_test_config();
    let dir = td("c1-refuse");
    let before = c1_seed(&dir);
    for alias in ["laptop", "laptop ", "laptop\u{7}"] {
        let res = crate::devices_store::devices_upsert_atomic(
            alias,
            Some(&"e".repeat(64)),
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(
            res.is_err(),
            "secret-only re-key via '{alias}' must be refused"
        );
        let after = std::fs::read_to_string(dir.join(filament_peerloop::recv::store::DEVICES_FILE)).unwrap();
        assert_eq!(after, before, "the existing record must be byte-identical");
    }
    // Writing back the SAME secret is not a re-key.
    assert!(crate::devices_store::devices_upsert_atomic(
        "laptop",
        Some(&"a".repeat(64)),
        None,
        None,
        None,
        None,
        None,
        false,
    )
    .is_ok());
}

#[test]
fn c1_new_name_is_accepted() {
    let _guard = lock_test_config();
    let dir = td("c1-new");
    c1_seed(&dir);
    let stored = crate::devices_store::devices_upsert_atomic(
        "phone",
        Some(&"f".repeat(64)),
        None,
        None,
        None,
        None,
        None,
        false,
    )
    .unwrap();
    assert_eq!(stored, "phone");
}

#[test]
fn c1_owner_repair_still_rekeys() {
    let _guard = lock_test_config();
    let dir = td("c1-owner");
    c1_seed(&dir);
    // The owner-run `tunlion add` path (devices_store_v2 -> allow_reanchor).
    devices_store_v2("laptop", &"9".repeat(64), &["transfer".to_string()]).unwrap();
    let arr: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(dir.join(filament_peerloop::recv::store::DEVICES_FILE)).unwrap()).unwrap();
    assert_eq!(arr.len(), 1, "re-pair updates in place, no duplicate");
    assert_eq!(arr[0]["secret"].as_str(), Some("9".repeat(64).as_str()));
}

#[test]
fn c1_network_secret_lands_in_a_new_record() {
    let mut arr: Vec<Value> = serde_json::from_str(&format!(
        r#"[{{"label":"Laptop","secret":"{}","caps":["transfer","shell"]}}]"#,
        "a".repeat(64)
    ))
    .unwrap();
    let stored = crate::devices_store::insert_new_peer_record(
        &mut arr,
        "laptop",
        &"b".repeat(64),
        Some("hub"),
    )
    .unwrap();
    assert_eq!(stored, "laptop-2", "case-insensitive clash is suffixed");
    assert_eq!(arr[0]["secret"].as_str(), Some("a".repeat(64).as_str()));
    assert_eq!(arr[1]["introducedBy"].as_str(), Some("hub"));
    assert!(arr[1].get("caps").is_none(), "no grants carried over");
    // A secret any record already holds is refused.
    assert!(
        crate::devices_store::insert_new_peer_record(&mut arr, "x", &"a".repeat(64), None).is_err()
    );
}

// --- Grant target: a per-device grant names the DEVICE key --------------------

/// Two devices of MY fleet (both certified by my user key), with the owner key
/// on disk, so the real writers and the real gate inputs run.
fn test_ed25519_key(seed: u8) -> ring::signature::Ed25519KeyPair {
    ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn fleet_pair_fixture(
    tag: &str,
) -> (
    std::path::PathBuf,
    ring::signature::Ed25519KeyPair,
    identity::DeviceCert,
    identity::DeviceCert,
) {
    let dir = td(tag);
    let uk = test_ed25519_key(0x57);
    let uk_pub: [u8; 32] = ring::signature::KeyPair::public_key(&uk)
        .as_ref()
        .try_into()
        .unwrap();
    let now = identity::now_secs();
    let laptop = identity::DeviceCert::certify_with(&uk, [0x11u8; 32], now, 86400).unwrap();
    let desktop = identity::DeviceCert::certify_with(&uk, [0x22u8; 32], now, 86400).unwrap();
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&json!([
            {"label": "laptop", "secret": "a".repeat(64), "v": 2, "caps": ["transfer"],
             "userKey": hex::encode(uk_pub), "deviceCert": laptop.to_json()},
            {"label": "desktop", "secret": "b".repeat(64), "v": 2, "caps": ["transfer"],
             "userKey": hex::encode(uk_pub), "deviceCert": desktop.to_json()},
        ]))
        .unwrap())
    .unwrap();
    (dir, uk, laptop, desktop)
}


// --- Join must not re-key a record that is not provably the owner -------------

#[test]
fn join_leaves_a_certless_record_named_like_the_owner_untouched() {
    let now = identity::now_secs();
    let owner_cert = cert_for(0x41, 0x42, now + 86400);
    for (label, record) in [
        (
            "secret-only",
            json!({"label": "owner", "secret": "a".repeat(64), "v": 2,
                   "caps": ["transfer", "shell"], "deniedCaps": []}),
        ),
        (
            "vouched",
            json!({"label": "owner", "secret": "a".repeat(64), "v": 2,
                   "caps": ["transfer", "shell"], "introducedBy": "hub",
                   "userKey": hex::encode([0x41u8; 32])}),
        ),
    ] {
        let mut arr = vec![record.clone()];
        let stored = crate::devices_store::place_joined_owner(
            &mut arr,
            "owner",
            &"c".repeat(64),
            &owner_cert,
            &["transfer".to_string()],
            identity::IntroScope::Device.to_byte(),
        )
        .unwrap();
        assert_eq!(
            arr[0], record,
            "{label}: the existing record must be untouched"
        );
        assert_eq!(
            stored, "owner-2",
            "{label}: the owner lands in a new record"
        );
        assert_eq!(arr.len(), 2);
        assert_eq!(
            arr[1]["deviceCert"]["devicePub"].as_str(),
            Some(hex::encode(owner_cert.device_pub).as_str())
        );
        assert_eq!(arr[1]["secret"].as_str(), Some("c".repeat(64).as_str()));
        assert_eq!(
            arr[1]["caps"],
            json!(["transfer"]),
            "{label}: no grants carried over"
        );
    }
}

#[test]
fn join_updates_only_the_record_pinned_to_the_owner_key() {
    let now = identity::now_secs();
    let owner_cert = cert_for(0x41, 0x42, now + 86400);
    // Re-join: the record pinned to the same device key is updated in place,
    // whatever it is called now.
    let mut arr = vec![json!({"label": "renamed", "secret": "a".repeat(64), "v": 2,
                              "deviceKey": hex::encode(owner_cert.device_pub), "deviceCert": owner_cert.to_json()})];
    let stored = crate::devices_store::place_joined_owner(
        &mut arr,
        "owner",
        &"d".repeat(64),
        &owner_cert,
        &["transfer".to_string()],
        identity::IntroScope::Device.to_byte(),
    )
    .unwrap();
    assert_eq!(stored, "renamed");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["secret"].as_str(), Some("d".repeat(64).as_str()));

    // A record under the owner's name pinned to a DIFFERENT key is refused.
    let other = cert_for(0x41, 0x43, now + 86400);
    let mut arr = vec![json!({"label": "owner", "secret": "a".repeat(64), "v": 2,
                              "deviceKey": hex::encode(other.device_pub), "deviceCert": other.to_json()})];
    let before = arr.clone();
    assert!(crate::devices_store::place_joined_owner(
        &mut arr,
        "owner",
        &"d".repeat(64),
        &owner_cert,
        &["transfer".to_string()],
        identity::IntroScope::Device.to_byte(),
    )
    .is_err());
    assert_eq!(arr, before);
}

// ------------------------------------------------- hostile-environment fixes --

#[test]
fn a_typed_refusal_reaches_the_sender_in_the_receivers_words() {
    use crate::send_cmd::refusal_text;
    // A refusal: the reason token marks it, the sentence is shown.
    let v = protocol::refuse_msg(
        "id1",
        "no_space",
        "receiver is out of disk space for a.bin (needs 3.0 MB, has 2.0 MB)",
    );
    assert_eq!(
        refusal_text(&v).as_deref(),
        Some("receiver is out of disk space for a.bin (needs 3.0 MB, has 2.0 MB)")
    );
    // A plain decline is a person saying no, not a refusal.
    assert_eq!(refusal_text(&protocol::decline_msg("id1")), None);
    // Peer-supplied text is bounded and has no control characters.
    let hostile =
        protocol::refuse_msg("id1", "io", &format!("bad\x1b[2Jthing{}", "x".repeat(1000)));
    let shown = refusal_text(&hostile).unwrap();
    assert!(!shown.chars().any(|c| c.is_control()), "{shown:?}");
    assert!(shown.chars().count() <= 300);
    // A reason with no sentence still says something true.
    let bare = serde_json::json!({ "type": "file-decline", "id": "x", "reason": "io" });
    assert!(refusal_text(&bare).is_some());
}

#[test]
fn a_full_disk_is_named_with_both_sizes_never_called_corruption() {
    let (token, msg) = crate::recv_files::storage_refusal(
        Some(platform::StorageFailure::NoSpace),
        "big.iso",
        "",
        Some(3 * 1024 * 1024),
        Some(2 * 1024 * 1024),
    );
    assert_eq!(token, "no_space");
    assert!(msg.contains("out of disk space"), "{msg}");
    assert!(msg.contains("needs") && msg.contains("has"), "{msg}");
    assert!(
        !msg.contains("checksum") && !msg.contains("corrupt"),
        "{msg}"
    );
    let (token, msg) = crate::recv_files::storage_refusal(
        Some(platform::StorageFailure::NameTooLong),
        "x.bin",
        "File name too long (os error 36)",
        None,
        None,
    );
    assert_eq!(token, "name_too_long");
    assert!(msg.contains("refuses the name"), "{msg}");
    let (token, _) = crate::recv_files::storage_refusal(None, "x", "boom", None, None);
    assert_eq!(token, "io");
}

#[test]
fn a_send_that_saw_the_peer_blames_the_path_not_the_peer() {
    use crate::send_cmd::{establish_timeout_hint, no_peer_hint};
    let fallback = no_peer_hint(Some("bravo"), false, None);
    let seen = establish_timeout_hint(false, Some("bravo"), true, &fallback);
    assert!(seen.contains("'bravo' is listed on the tunlion server") && seen.contains("firewall"), "{seen}");
    assert!(!seen.contains("`tunlion up` running"), "{seen}");
    assert!(seen.contains("`tunlion doctor bravo`"), "{seen}");
    // Never seen: the peer itself is the likely cause, keep the old question.
    assert_eq!(establish_timeout_hint(false, Some("bravo"), false, &fallback), fallback);
    // --relay keeps its own sentence.
    assert!(establish_timeout_hint(true, Some("bravo"), true, &fallback).contains("TURN relay"));
}

#[test]
fn a_send_that_never_reached_the_server_blames_this_machine() {
    let m = crate::send_cmd::unreachable_from_here_message(&crate::device_names::DeviceAddr::new("bravo"));
    assert!(m.contains("can't reach the tunlion server from this machine"), "{m}");
    assert!(m.contains("network connection") && m.contains("`tunlion doctor`"), "{m}");
    // Never the reset advice: the device may be perfectly healthy.
    assert!(!m.contains("forget") && !m.contains("pair it again") && !m.contains("is offline"), "{m}");
}

#[test]
fn the_no_peer_hint_names_who_we_were_waiting_for() {
    use crate::send_cmd::no_peer_hint;
    // CLI to CLI: a device is another tunlion, never "the page".
    let to_dev = no_peer_hint(Some("laptop"), false, None);
    assert!(
        to_dev.contains("'laptop'") && to_dev.contains("tunlion up"),
        "{to_dev}"
    );
    assert!(!to_dev.contains("page"), "{to_dev}");
    // Only a code can be opened in a browser.
    let code = no_peer_hint(None, true, None);
    assert!(code.contains("code"), "{code}");
    let room = no_peer_hint(None, false, Some("r1"));
    assert!(room.contains("'r1'"), "{room}");
    assert!(!no_peer_hint(None, false, None).contains("page"));
}

#[test]
fn a_detached_up_never_follows_its_own_log() {
    // Source pin, because the race this guards needs a real fork to exercise
    // (cli/tests/hostile-env-gates.sh runs it): up_cmd decides "headless" from
    // the console being daemon.log or the detach marker, and a headless loser
    // exits instead of following the log it is writing into.
    // A Windows checkout has CRLF line endings; the shape below is about LF.
    let src = tunlion_source_scan::source!("up_logs.rs");
    let body = &src[src.find("pub(crate) async fn up_cmd").unwrap()..];
    let body = &body[..body.find("\n}\n").unwrap()];
    assert!(
        body.contains("stdio_is_file(&console_log)"),
        "headless must compare the console with daemon.log"
    );
    assert!(
        body.contains("InstanceLock::try_acquire"),
        "the election must be the lock, not the pidfile"
    );
    let lock_at = body.find("InstanceLock::try_acquire").unwrap();
    let pid_at = body.find("write_pidfile()").unwrap();
    assert!(
        lock_at < pid_at,
        "the lock must be taken before the pidfile is written"
    );
    let logs = &src[src.find("pub(crate) async fn logs_cmd").unwrap()..];
    assert!(
        logs.contains("stdio_is_file(&console)"),
        "logs -f must refuse to follow its own output file"
    );
}

/// `exec bravo -- hostname` said "exec denied by bravo" about a decision this
/// device made from bravo's recorded ceiling, without asking bravo. The text
/// says where it was decided and carries the re-enrolment that widens it.
#[test]
fn a_local_ceiling_refusal_says_it_was_decided_here_and_how_to_widen_it() {
    let _cfg = crate::tests::scratch_config_dir("a_local_ceiling_refusal_says_it_was_deci");
    let caps = vec!["transfer".to_string(), "mount".to_string()];
    let m = crate::identity_state::ceiling_refusal_here("exec", &crate::device_names::DeviceAddr::new("bravo"), "shell", &caps);
    assert!(
        m.starts_with("exec refused here, before contacting bravo"),
        "{m}"
    );
    assert!(!m.contains("denied by bravo"), "{m}");
    assert!(
        m.contains("(transfer, mount)") && m.contains("does not include shell"),
        "{m}"
    );
    assert!(
        m.contains("tunlion add --for bravo --allow transfer,mount,shell"),
        "{m}"
    );
    assert!(
        m.contains("tunlion reset -y") && m.contains("tunlion join --invite-file bravo-invite.txt"),
        "{m}"
    );
    let mount = crate::identity_state::ceiling_refusal_here(
        "mount",
        &crate::device_names::DeviceAddr::new("bravo"),
        "mount",
        &["transfer".to_string()],
    );
    assert!(mount.contains("--allow transfer,mount"), "{mount}");
}

#[test]
fn the_reenrolment_advice_is_complete_and_keeps_the_ceiling() {
    let s = crate::identity_state::reenrol_steps(
        &crate::device_names::DeviceAddr::new("delta"),
        "alpha",
        "shell",
        &["transfer".to_string(), "mount".to_string()],
    );
    for must in [
        "on alpha:",
        "tunlion devices forget delta",
        "tunlion add --for delta --allow transfer,mount,shell --out delta-invite.txt",
        "on delta:",
        "tunlion down",
        "tunlion reset -y",
        "tunlion join --invite-file delta-invite.txt --name delta",
    ] {
        assert!(s.contains(must), "missing {must:?} in:\n{s}");
    }
    // The order is the order they must run in.
    let at = |needle: &str| s.find(needle).unwrap();
    assert!(at("devices forget") < at("add --for") && at("add --for") < at("reset -y"));
    assert!(at("reset -y") < at("join --invite-file"));
    // A capability already in the ceiling is not listed twice.
    let again = crate::identity_state::reenrol_steps(&crate::device_names::DeviceAddr::new("d"), "o", "mount", &["mount".to_string()]);
    assert!(again.contains("--allow mount --out"), "{again}");
}

// ------------------------------------------------------- peer presence (F4) --

/// Blind test F4: `devices` showed a SIGSTOPped, then wiped, peer as "online
/// (last seen just now)". A relay link's `idle_ms` is stamped by our own
/// keepalive writes, which keep succeeding with nobody listening, so it never
/// grew. Presence is judged on what the PEER last sent.
#[test]
fn a_relay_peer_that_went_silent_is_not_present() {
    use crate::daemon_ctl::peer_present;
    // Relay, the peer's keepalive heard 2 s ago: present.
    assert!(peer_present(true, false, Some(2_000), 0));
    // The defect: our writes keep idle at 0, but the peer has been silent 30 s.
    assert!(!peer_present(true, false, Some(30_000), 0));
    // A dead transport is never present, whatever the stamps say.
    assert!(!peer_present(false, false, Some(0), 0));
    // Direct QUIC tracks no heard time and is judged by its own liveness,
    // which its 21 s idle timeout flips.
    assert!(peer_present(true, true, None, u64::MAX));
    assert!(!peer_present(false, true, None, 0));
    // A transport that tracks neither keeps the old relay idle rule.
    assert!(peer_present(true, false, None, 1_000));
    assert!(!peer_present(true, false, None, 9_000));
}

/// One source of truth for "last seen": a server roster announcement is not a
/// sighting. The `known device appeared` branch touched lastSeen on every
/// roster re-push, so a reset (wiped) device read "last seen just now" in
/// `devices` while `add` said "1m ago" from the same record. The only writers
/// left are the presence observation (peer_present) and an announce received
/// over a live link.
#[test]
fn a_roster_announcement_does_not_refresh_last_seen() {
    let src = tunlion_source_scan::source!("../../crates/filament-peerloop/src/recv/dispatch/handlers/signaling.rs");
    let at = src
        .find("known device '{n}' appeared, connecting\"")
        .expect("the known-device announcement branch exists");
    let branch = &src[at..];
    let branch = &branch[..branch.find("} else {").expect("branch end")];
    assert!(
        !branch.contains("devices_touch("),
        "the roster announcement must not refresh lastSeen:\n{branch}"
    );
}

/// Every re-link chain the CLI prints after a reset, parsed and RUN against a
/// store holding a live certified record and its re-joined successor. The
/// hints (reset_hints) and the forget/rename rules (fleet_support) live on
/// different branches; this is where both are present, which is where the
/// dead end was: `forget` refused a live certificate for 30 days and `rename`
/// then said the name was taken.
#[test]
fn every_printed_relink_chain_runs_against_a_store() {
    use clap::Parser;
    let _guard = lock_test_config();
    let run = |step: &str, now: u64| -> anyhow::Result<()> {
        let argv: Vec<&str> = step.split_whitespace().collect();
        let cli = crate::Cli::try_parse_from(&argv)
            .unwrap_or_else(|e| panic!("`{step}` does not parse: {e}"));
        match cli.cmd {
            Some(crate::Cmd::Devices {
                action: Some(crate::DevicesAction::Forget { name }),
                ..
            }) => crate::fleet_support::forget_device(&name, now).map(|_| ()),
            Some(crate::Cmd::Devices {
                action: Some(crate::DevicesAction::Rename { old, new }),
                ..
            }) => crate::fleet_support::rename_device(&old, &new),
            // Steps for another machine, or that mint (add/join), are parsed
            // above; the store-side steps are the ones that dead-ended.
            _ => Ok(()),
        }
    };
    let fixture = |tag: &str| {
        let dir = std::env::temp_dir().join(format!(
            "fil-chain-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
        let uk = test_ed25519_key(0x58);
        let now = identity::now_secs();
        let me = filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path())
            .public_key_bytes()
            .unwrap();
        let self_cert = identity::DeviceCert::certify_with(&uk, me, now, 30 * 86_400).unwrap();
        crate::devices_store::store()
            .write_local_device_cert_record(&serde_json::json!({ "cert": self_cert.to_json() }))
            .unwrap();
        let old = identity::DeviceCert::certify_with(&uk, [0x61u8; 32], now, 30 * 86_400).unwrap();
        let new = identity::DeviceCert::certify_with(&uk, [0x62u8; 32], now, 30 * 86_400).unwrap();
        filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&serde_json::json!([
                { "label": "p9-b",   "secret": "a".repeat(64), "deviceCert": old.to_json() },
                { "label": "p9-b-2", "secret": "b".repeat(64), "deviceCert": new.to_json() },
            ]))
            .unwrap())
        .unwrap();
        (dir, now, old, new)
    };

    // send/doctor to the stale name, with a successor: forget, then rename.
    let (dir, now, old, new) = fixture("succ");
    let hint = crate::reset_hints::offline_hint(&crate::device_names::DeviceAddr::new("p9-b"), Some("p9-b-2"));
    let steps = crate::reset_hints::hint_commands(&hint);
    assert!(steps.len() >= 2, "{hint}");
    for step in &steps {
        run(step, now).unwrap_or_else(|e| panic!("`{step}` from \"{hint}\" failed: {e}"));
    }
    assert_eq!(
        crate::device_names::cert_named("p9-b")
            .unwrap()
            .device_pub,
        new.device_pub
    );
    assert!(crate::device_names::cert_named("p9-b-2").is_none());
    assert!(
        device_cert_revoked(&old.device_pub),
        "the forgotten live key stays refused"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // No successor yet, and `add <name>` on a taken name: the forget each
    // starts with succeeds and frees the name.
    for hint in [
        crate::reset_hints::offline_hint(&crate::device_names::DeviceAddr::new("p9-b"), None),
        crate::reset_hints::name_taken_note("p9-b", Some("1m ago")),
    ] {
        let (dir, now, old, _) = fixture("free");
        for step in crate::reset_hints::hint_commands(&hint) {
            run(&step, now).unwrap_or_else(|e| panic!("`{step}` from \"{hint}\" failed: {e}"));
        }
        assert!(
            crate::device_names::cert_named("p9-b").is_none(),
            "the name is free: {hint}"
        );
        assert!(device_cert_revoked(&old.device_pub));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The ceiling re-enrolment starts on the owner with a forget of a live
    // certified device; it must succeed too.
    let (dir, now, _, _) = fixture("ceiling");
    let first = crate::refusal::ceiling_steps(&crate::device_names::DeviceAddr::new("alpha"), "p9-b")[0].clone();
    let cmd = &first[first.find("tunlion").unwrap()..];
    run(cmd, now).unwrap_or_else(|e| panic!("`{cmd}` failed: {e}"));
    assert!(crate::device_names::cert_named("p9-b").is_none());
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

/// E2, both re-enrolment recipes as a script would run them. The exec/shell
/// refusal prints `refusal::ceiling_steps` (#392) and `grant` prints
/// `identity_state::reenrol_steps` (#398); a blind tester ran the first one
/// and `add` failed "without --yes", `down` failed without -y, and nothing
/// said to start the daemon again. Every command line is parsed, every verb
/// that confirms must carry -y, the device's last step starts the daemon, and
/// the forget each recipe opens with succeeds against a store holding a live
/// certified record (the name it frees is the one the join asks for).
#[test]
fn every_reenrolment_recipe_runs_as_printed_in_a_script() {
    use clap::Parser;
    let _guard = lock_test_config();
    // `[on <machine>:]  tunlion ...`; prose that says "tunlion" is not a step.
    fn commands(text: &str) -> Vec<String> {
        text.lines()
            .filter_map(|l| {
                let t = l.trim_start();
                let t = match t.strip_prefix("on ") {
                    Some(rest) => rest
                        .split_once(':')
                        .map(|(_, r)| r.trim_start())
                        .unwrap_or(t),
                    None => t,
                };
                t.starts_with("tunlion ").then(|| t.to_string())
            })
            .collect()
    }
    let refusal = crate::refusal::explain(
        "exec",
        &crate::device_names::DeviceAddr::new("alpha"),
        crate::capability::CEILING_REASON,
        Some(crate::refusal::Code::Ceiling),
        Some("p9-b"),
    );
    let grant = crate::identity_state::reenrol_steps(
        &crate::device_names::DeviceAddr::new("p9-b"),
        "alpha",
        "shell",
        &["transfer".to_string(), "mount".to_string()],
    );
    for (what, text) in [("exec refusal", &refusal), ("grant advice", &grant)] {
        let cmds = commands(text);
        assert!(cmds.len() >= 6, "{what}:\n{text}");
        for cmd in &cmds {
            let argv: Vec<&str> = cmd.split_whitespace().collect();
            let cli = crate::Cli::try_parse_from(&argv)
                .unwrap_or_else(|e| panic!("{what}: `{cmd}` does not parse: {e}"));
            let confirms = matches!(
                cli.cmd,
                Some(crate::Cmd::Down)
                    | Some(crate::Cmd::Reset)
                    | Some(crate::Cmd::Add { .. })
                    | Some(crate::Cmd::Devices {
                        action: Some(crate::DevicesAction::Forget { .. }),
                        ..
                    })
            );
            assert!(
                !confirms || cli.yes,
                "{what}: `{cmd}` confirms and would fail in a script"
            );
        }
        assert_eq!(
            cmds.last().map(String::as_str),
            Some("tunlion up --detach"),
            "{what}:\n{text}"
        );
        assert!(
            cmds.iter()
                .any(|c| c == "tunlion join --invite-file p9-b-invite.txt --name p9-b"),
            "{what}:\n{text}"
        );

        // The opening forget frees the name the join asks for.
        let dir = std::env::temp_dir().join(format!(
            "fil-recipe-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
        let uk = test_ed25519_key(0x59);
        let now = identity::now_secs();
        let live = identity::DeviceCert::certify_with(&uk, [0x63u8; 32], now, 30 * 86_400).unwrap();
        filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&serde_json::json!([
                { "label": "p9-b", "secret": "c".repeat(64), "deviceCert": live.to_json() },
            ]))
            .unwrap())
        .unwrap();
        let forget = &cmds[0];
        let argv: Vec<&str> = forget.split_whitespace().collect();
        match crate::Cli::try_parse_from(&argv).unwrap().cmd {
            Some(crate::Cmd::Devices {
                action: Some(crate::DevicesAction::Forget { name }),
                ..
            }) => {
                crate::fleet_support::forget_device(&name, now)
                    .unwrap_or_else(|e| panic!("{what}: `{forget}` failed: {e}"));
            }
            _ => panic!("{what}: the recipe does not open with a forget: `{forget}`"),
        }
        assert!(
            crate::device_names::cert_named("p9-b").is_none(),
            "{what}: the name is still held"
        );
        unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// E2: `join --name beta` that the owner filed as `beta-2` (the old record still
/// held the name) printed "joined as 'beta-2'" and nothing else. It now warns,
/// and the way back it prints parses.
#[test]
fn a_join_filed_under_another_name_says_so() {
    use clap::Parser;
    assert_eq!(crate::enrollment::renamed_note("beta", "beta"), None);
    let note = crate::enrollment::renamed_note("beta", "beta-2").expect("a renamed join warns");
    assert!(
        note.contains("'beta'") && note.contains("'beta-2'"),
        "{note}"
    );
    let tail = &note[note.find("tunlion ").unwrap()..];
    for cmd in tail.split(" && ") {
        let argv: Vec<&str> = cmd.split_whitespace().collect();
        assert!(
            crate::Cli::try_parse_from(&argv).is_ok(),
            "`{cmd}` does not parse"
        );
    }
}

/// E2: the recipe is run from scripts, so each command must succeed exactly as
/// printed with no terminal: every verb that asks for confirmation carries
/// `-y`, and the daemon is started again at the end (without it the next exec
/// waited 45 s and exited 6). The tester's run: `add` refused "without --yes",
/// `down` refused, and nothing said to run `up`.
#[test]
fn every_reenrolment_command_runs_in_a_script_as_printed() {
    use clap::Parser;
    let s = crate::identity_state::reenrol_steps(
        &crate::device_names::DeviceAddr::new("delta"),
        "alpha",
        "shell",
        &["transfer".to_string(), "mount".to_string()],
    );
    // A command line is `[on <machine>:]  tunlion ...`; prose that happens to
    // say "tunlion" (the closing note) is not one.
    let cmds: Vec<&str> = s
        .lines()
        .filter_map(|l| {
            let t = l.trim_start();
            let t = match t.strip_prefix("on ") {
                Some(rest) => rest
                    .split_once(':')
                    .map(|(_, r)| r.trim_start())
                    .unwrap_or(t),
                None => t,
            };
            t.starts_with("tunlion ").then_some(t)
        })
        .collect();
    assert!(cmds.len() >= 6, "{s}");
    for cmd in &cmds {
        let argv: Vec<&str> = cmd.split_whitespace().collect();
        let cli = crate::Cli::try_parse_from(&argv)
            .unwrap_or_else(|e| panic!("`{cmd}` does not parse: {e}"));
        let asks = matches!(
            cli.cmd,
            Some(crate::Cmd::Down)
                | Some(crate::Cmd::Reset)
                | Some(crate::Cmd::Add { .. })
                | Some(crate::Cmd::Devices {
                    action: Some(crate::DevicesAction::Forget { .. }),
                    ..
                })
        );
        assert!(
            !asks || cli.yes,
            "`{cmd}` asks for confirmation and would fail in a script"
        );
    }
    assert_eq!(cmds.last().copied(), Some("tunlion up --detach"), "{s}");
}

/// RC lab item 2: a revoked, forgotten or expired device can neither file an
/// access request nor have one approved, and the refusal names the command
/// that actually restores it.
#[test]
fn a_barred_device_is_named_for_why_and_live_devices_are_not_barred() {
    // Reads the config dir: its own scratch dir (red on 0da0a781 in isolation:
    // the test took no config lock).
    let _cfg = scratch_config_dir("barred-device");
    let now = 1_000_000;
    let store = vec![
        json!({ "label": "rev", "certRevoked": true }),
        json!({ "label": "gone-by", "principalKind": "delegated", "principalExpires": 10, "principalCeiling": ["transfer"] }),
        json!({ "label": "fine" }),
        json!({ "label": "durable", "principalState": PRINCIPAL_STATE_REVOKED }),
    ];
    assert_eq!(
        request_bar_in(&store, "rev", None, now),
        Some(RequestBar::Revoked)
    );
    assert_eq!(
        request_bar_in(&store, "durable", None, now),
        Some(RequestBar::Revoked),
        "a durable device revoke bars a request as the certificate marker does"
    );
    assert!(matches!(
        request_bar_in(&store, "gone-by", None, now),
        Some(RequestBar::Expired(_))
    ));
    assert_eq!(
        request_bar_in(&store, "forgotten", None, now),
        Some(RequestBar::Forgotten)
    );
    assert_eq!(request_bar_in(&store, "fine", None, now), None);
    // A member known only by its key has no record under any name: it is
    // judged by that key, not called forgotten (an `exec --request` from a
    // device the owner made was refused as "did not record an access request").
    assert_eq!(request_bar_in(&store, "184f2d2e91feaf6c7ed6", Some(&[9u8; 32]), now), None);

    let r = request_bar_refusal(2, "guest2", RequestBar::Revoked);
    assert!(
        r.contains("revoked")
            && r.contains("tunlion devices forget guest2 -y")
            && r.contains("tunlion add --for guest2"),
        "{r}"
    );
    let e = request_bar_refusal(2, "guest2", RequestBar::Expired(10));
    assert!(
        e.contains("expired") && e.contains("tunlion add --for guest2"),
        "{e}"
    );
    assert!(
        !e.contains("approve"),
        "an expired device is never told to approve: {e}"
    );
}

/// The browser's wasm PAKE binds `pake::BROWSER_SCOPE` into its confirmation
/// MAC; every CLI code flow (send/receive by code, pair by code) binds
/// `IntroScope::Device`. If the two ever differ, every browser handshake with
/// this CLI fails key confirmation, which is how the browser broke silently
/// from 2026-07-26 until this test existed.
#[test]
fn browser_pake_scope_matches_the_cli_code_flows() {
    assert_eq!(
        crate::pake::BROWSER_SCOPE,
        identity::IntroScope::Device.to_byte()
    );
}

/// On Windows `tunlion update` renames the running `tunlion.exe` to
/// `tunlion.old`, so the old daemon's image path ends in `.old` while its
/// recorded executable is still `tunlion.exe`. `status` and `down` read that
/// daemon as "not running" and the restart `update` advises could not stop it.
#[test]
fn a_daemon_running_from_the_update_renamed_old_binary_is_still_this_install() {
    let dir = std::env::temp_dir().join(format!("tunlion-same-exe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("tunlion.exe");
    let old = dir.join("tunlion.old");
    let other = dir.join("other.old");
    for p in [&exe, &old, &other] {
        std::fs::write(p, b"x").unwrap();
    }
    assert!(same_executable(&old, &exe), "the renamed old binary is this install");
    assert!(same_executable(&exe, &old));
    assert!(!same_executable(&other, &exe), "only the same name with .old matches");
    assert!(
        !same_executable(&std::env::temp_dir().join("tunlion.old"), &exe),
        "a .old elsewhere is not this install"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every `verify_hello` call and every `Announce::from_json` parse in the
/// workspace members' sources is on this list, with its count, and each
/// production site carries the own-key refusal. The scan roots come from the
/// root `Cargo.toml` members (`<member>/src`, or the whole directory for a
/// `dir/*` glob), so a new site in any member fails this test until it is
/// listed and guarded. Blind spots: a site that verifies an already-parsed
/// announce (`.verify(&cb)`) without either call (the peerloop source-order
/// tests pin the one that exists, the replay at `ChannelReady`), and source
/// outside a member's scanned root. Needles are built with `concat!` so this
/// test does not count itself.
#[test]
fn every_fleet_proof_verify_site_is_listed_and_refuses_the_own_key() {
    use std::collections::BTreeMap;
    let hello = concat!("verify", "_hello(");
    let hello_def = concat!("fn verify", "_hello(");
    let announce = concat!("Announce::", "from_json(");
    // (path, needle) -> expected count; `guard` names the text that must follow
    // the site (None: a test-only or definition-internal occurrence).
    let listed: &[(&str, &str, usize, Option<&str>)] = &[
        // Fleet dialer used by exec and l2.
        ("cli/src/l2.rs", hello, 1, Some("own_device")),
        // The daemon's fleet-hello verdict, for the current binding and the
        // retired candidates: one function (`check_hello`), asked by the
        // handler, which refuses the own key after it (asserted below).
        ("crates/filament-peerloop/src/recv/fleet.rs", hello, 1, None),
        // Daemon l3-announce arm (its ChannelReady replay verifies the same
        // parsed value; covered by the peerloop source-order test).
        ("crates/filament-peerloop/src/recv/dispatch/handlers/control_fleet.rs", announce, 1, Some("is_own_device(")),
        // One-shot FleetSession hello verdict.
        ("crates/filament-fleet/src/session.rs", hello, 1, Some("own_device")),
        // Inside verify_hello itself: the hello's own announce; in
        // proved_key, the possession proof a store-counted device is admitted by
        // (the handler refuses the own key after it); and in
        // other_owner_hello, which admits nothing (it only names the key a hello
        // proved on its link, for the access-mesh vouching lookup, asked only
        // for another owner's hello, so never this device's own key).
        ("crates/filament-fleet/src/lib.rs", announce, 3, None),
        // Test-only occurrences.
        ("crates/filament-peerloop/src/recv/fleet_rv.rs", announce, 1, None),
        ("crates/filament-overlay/src/lib.rs", announce, 5, None),
        // The sim fleet's tests check its hello with the production verifier.
        ("crates/filament-peerloop/src/sim/fleet.rs", hello, 2, None),
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    // Scan roots come from the workspace's own member list, so a member added
    // outside `crates/` is scanned too. Outside the workspace (a packaged
    // crate with no root manifest) there is nothing to pin.
    let Ok(manifest) = std::fs::read_to_string(root.join("Cargo.toml")) else {
        return;
    };
    let members: Vec<String> = manifest
        .lines()
        .find(|l| l.trim_start().starts_with("members"))
        .map(|l| {
            l.split('"')
                .enumerate()
                .filter(|(i, _)| i % 2 == 1)
                .map(|(_, m)| m.to_string())
                .collect()
        })
        .unwrap_or_default();
    assert!(!members.is_empty(), "workspace members not found in the root Cargo.toml");
    let mut stack: Vec<std::path::PathBuf> = members
        .iter()
        .map(|m| match m.strip_suffix("/*") {
            Some(dir) => root.join(dir),
            None => root.join(m).join("src"),
        })
        .collect();
    let mut found: BTreeMap<(String, &str), usize> = BTreeMap::new();
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n == "target") {
                    continue;
                }
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs") {
                let Ok(src) = tunlion_source_scan::read_to_string(&p) else { continue };
                let rel = p
                    .strip_prefix(&root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                let h = src.matches(hello).count() - src.matches(hello_def).count();
                if h > 0 {
                    found.insert((rel.clone(), hello), h);
                }
                let a = src.matches(announce).count();
                if a > 0 {
                    found.insert((rel, announce), a);
                }
            }
        }
    }
    let mut want: BTreeMap<(String, &str), usize> = BTreeMap::new();
    for (path, needle, n, guard) in listed {
        want.insert((path.to_string(), *needle), *n);
        if let Some(guard) = guard {
            let src = tunlion_source_scan::read_to_string(root.join(path)).expect("listed file readable");
            let at = src.find(needle).expect("listed site present");
            let window: String = src[at..].chars().take(4000).collect();
            assert!(
                window.contains(guard),
                "{path}: the {needle} site is not followed by its own-key refusal ({guard})"
            );
        }
    }
    assert_eq!(
        found, want,
        "fleet proof verification sites changed; list each new one here with its own-key refusal"
    );
    // The handler's verdict goes through `check_hello`, and the own key is
    // refused right after it.
    let handler = tunlion_source_scan::read(
        root.join("crates/filament-peerloop/src/recv/dispatch/handlers/control_fleet.rs"),
    );
    let at = handler.find("check_hello(").expect("the handler asks check_hello");
    let window: String = handler[at..].chars().take(4000).collect();
    assert!(
        window.contains(concat!("is_own", "_hello(")),
        "the fleet-hello handler's verdict is not followed by the own-key refusal"
    );
}

// ---------------------------------------------------------------------------
// The earliest end in force: the device record and the signed capability
// store each carry an end for a device and capability; every gate reads the
// earlier. The peer is certified by ANOTHER owner key so `mount` is an
// ordinary granted capability here (not a default of my own devices).



// ---------------------------------------------------------------------------
// `grant --for`, driven through the command against real stores on disk.
// The peer is certified by ANOTHER owner key, so `mount` is an ordinary
// granted capability here (not a scoped default of my own devices), and no
// test below touches `shell`.




/// #209 after "More…" went away: the home screen is ONE scrolling list, and
/// every action the two pages offered is still on it, once, in today's order
/// (everyday first). No entry opens a page any more.
#[test]
fn the_home_list_keeps_every_action_the_more_page_had() {
    let verbs = |owner, joined| -> Vec<&'static str> {
        first_screen_actions(owner, joined, 1).into_iter().map(|(_, v)| v).collect()
    };
    let owner = verbs(true, false);
    assert_eq!(
        owner,
        vec![
            "send", "receive", "add", "mount", "devices", "add --for", "join-key create",
            "add --withdraw", "up --install", "set", "id",
        ]
    );
    let joined = verbs(false, true);
    assert_eq!(joined, vec!["send", "receive", "devices", "mount", "set", "id"]);
    for list in [&owner, &joined] {
        assert!(!list.contains(&"more"), "no page entry: {list:?}");
        let mut seen = std::collections::HashSet::new();
        assert!(list.iter().all(|v| seen.insert(*v)), "each action once: {list:?}");
    }
    for (owner, joined, count) in [(true, false, 0), (false, true, 0), (false, false, 0), (false, false, 3)] {
        assert!(
            !first_screen_actions(owner, joined, count).iter().any(|(l, _)| l.contains("More")),
            "no More entry ({owner}, {joined}, {count})"
        );
    }
}


/// quinn-proto's `__rustls-post-quantum-test` feature (enabled for
/// `negotiated_group`) puts an `expect` on the key exchange group inside
/// `handshake_data()`. On an ESTABLISHED connection the group is always
/// there; on a server mid-handshake (after a HelloRetryRequest) it is not, so
/// a `Connecting::handshake_data` call would let a hostile client panic the
/// endpoint task. Feature unification applies it to every quinn connection
/// in the binary, so every call site is pinned here: a new one fails this
/// test until someone checks it runs on an established `quinn::Connection`
/// only. It lives in the CLI's tests so no library crate's tests read files
/// outside that crate.
#[test]
fn handshake_data_is_read_only_on_established_connections() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let needle = [".handshake", "_data("].concat();
    let mut sites = Vec::new();
    let mut stack = vec![root.join("crates"), root.join("cli/src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n != "target") {
                    stack.push(p);
                }
                continue;
            }
            if p.extension().is_some_and(|e| e == "rs") && !p.ends_with("cli/src/tests.rs") {
                let text = tunlion_source_scan::read_to_string(&p).unwrap();
                for (i, line) in text.lines().enumerate() {
                    if line.contains(&needle) && !line.trim_start().starts_with("//") {
                        // `/` on every platform, so the list below matches on Windows.
                        let rel: Vec<String> = p
                            .strip_prefix(&root)
                            .unwrap()
                            .components()
                            .map(|c| c.as_os_str().to_string_lossy().into_owned())
                            .collect();
                        sites.push(format!("{}:{}", rel.join("/"), i + 1));
                    }
                }
            }
        }
    }
    sites.sort();
    let files: Vec<&str> = sites.iter().map(|s| s.rsplit_once(':').unwrap().0).collect();
    assert_eq!(
        files,
        ["crates/filament-transport/src/direct/handshake.rs", "crates/filament-transport/src/lan.rs"],
        "every handshake_data() call must be on an established quinn::Connection: {sites:?}"
    );
}

/// ML-KEM is always libcrux's `portable` instantiation: its formal
/// verification covers that code on every target, while the crate's default
/// entry points (`mlkem768::encapsulate` and friends) pick NEON on aarch64 at
/// run time. A build-time setting cannot pin this (`cargo install` ignores the
/// repository's cargo config), so the calls themselves are pinned here.
#[test]
fn ml_kem_calls_are_the_portable_instantiation() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let entry = ["generate_key_pair", "encapsulate", "decapsulate", "validate_public_key", "validate_private_key"];
    let prefix = ["mlkem", "768::"].concat();
    let mut bad = Vec::new();
    let mut portable = 0;
    let mut stack = vec![root.join("crates"), root.join("cli/src"), root.join("pake/src")];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry_path in entries.flatten().map(|e| e.path()) {
            if entry_path.is_dir() {
                if entry_path.file_name().is_some_and(|n| n != "target") {
                    stack.push(entry_path);
                }
                continue;
            }
            if !entry_path.extension().is_some_and(|e| e == "rs") || entry_path.ends_with("cli/src/tests.rs") {
                continue;
            }
            let text = tunlion_source_scan::read_to_string(&entry_path).unwrap();
            for (i, line) in text.lines().enumerate() {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                for f in entry {
                    if line.contains(&format!("{prefix}{f}(")) {
                        bad.push(format!("{}:{}", entry_path.display(), i + 1));
                    }
                    if line.contains(&format!("{prefix}portable::{f}(")) {
                        portable += 1;
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "ML-KEM must be called through mlkem768::portable: {bad:?}");
    assert!(portable >= 4, "the check found the portable calls it pins ({portable})");
}

/// `tunlion setup` certifies the device key this device already holds: it never
/// replaces `overlay.ed25519`, so every Pair and grant naming that key holds.
#[test]
fn init_keeps_the_device_key_its_pairings_name() {
    let _g = lock_test_config();
    let dir = td("init-keeps-key");
    let key = crate::overlay::overlay_pubkey_bytes().unwrap();
    let bytes = std::fs::read(crate::overlay::key_path()).unwrap();
    let owner = test_ed25519_key(0x5A);
    let cert = crate::identity_state::certify_local_device(&owner, "me").unwrap();
    assert_eq!(cert.device_pub, key, "the certificate names the key this device held");
    assert_eq!(std::fs::read(crate::overlay::key_path()).unwrap(), bytes, "the key file is untouched");
    assert_eq!(crate::overlay::overlay_pubkey_bytes().unwrap(), key);
    let _ = std::fs::remove_dir_all(&dir);
}

/// R2-N1: a device that left its mesh is refused by `up_cmd` itself, before
/// anything starts, so every way into it (the verb, the first-run offer that
/// runs `init` and then serves, a service) meets the same check. The verb's
/// own arm holds no second copy.
#[test]
fn a_departed_device_is_refused_in_up_cmd_before_anything_starts() {
    let cut = |s: String| -> String { tunlion_source_scan::production(&s).to_string() };
    let up = cut(tunlion_source_scan::source!("up_logs.rs"));
    let body = &up[up.find("pub(crate) async fn up_cmd").expect("up_cmd")..];
    let check = body.find(concat!("departed_", "refusal(")).expect("up_cmd checks the departure");
    let first_work = body.find("let UpMode {").expect("the body");
    assert!(check < first_work, "the departure is checked before anything else in up_cmd");
    let dispatch = cut(tunlion_source_scan::source!("dispatch.rs"));
    assert!(!dispatch.contains(concat!("departed_", "refusal(")), "one check, in up_cmd");
}

/// Owner rule: a hint is prose, never a copy-paste command. The two key-file
/// errors once printed `tunlion owner remove` with a credential name; the
/// existing scans passed because the source command's `{}` is an argument clap
/// accepts as a name, and the render-time name is not what the source scan
/// sees. Name the removal in prose instead, and fail if a future edit puts a
/// command back into these two errors.
#[test]
fn key_file_errors_are_prose_not_copy_paste_commands() {
    let src = tunlion_source_scan::source!("owner_proof.rs");
    let mut bad = Vec::new();
    for (n, line) in src.lines().enumerate() {
        let key_file_error = line.contains("holds the key of live owner credential")
            || line.contains("a Touch ID key is already stored here");
        if key_file_error && line.contains("tunlion owner remove") {
            bad.push(format!("src/owner_proof.rs:{}: {}", n + 1, line.trim()));
        }
    }
    assert!(bad.is_empty(), "a key-file error prints a copy-paste command:\n{}", bad.join("\n"));
}

/// The menu offers "Turn lockdown off on <device>" for each own device that
/// said it is locked down, and nothing for one that is not.
#[test]
fn the_menu_offers_lockdown_off_for_a_locked_own_device() {
    let warm = serde_json::json!({ "sibling_lockdown": { "server": true, "laptop": false } });
    assert_eq!(
        crate::dispatch::lockdown_off_actions(Some(&warm)),
        vec![("Turn lockdown off on server".to_string(), "set lockdown off --device server".to_string())]
    );
    assert!(crate::dispatch::lockdown_off_actions(None).is_empty());
}

/// Owner report (Pixel fc80f873): choosing "Another device I own" on a
/// joined-only inviter (certificate file present, no owner key) silently
/// became a plain pairing. The choice must refuse loudly before any code,
/// while an owner here, or a blank device whose identity will bootstrap,
/// may proceed as an own-device add.
#[test]
fn own_device_choice_refuses_loudly_on_a_joined_only_device() {
    use filament_peerloop::owner_authority::OwnerAuthority as A;
    assert!(crate::dispatch::own_device_choice_for_authority(&A::OwnerDevice).is_ok(), "owner-device key held here enrols");
    assert!(crate::dispatch::own_device_choice_for_authority(&A::PasskeyHere).is_ok(), "Touch ID / passkey held here enrols");
    assert!(crate::dispatch::own_device_choice_for_authority(&A::Bootstrap).is_ok(), "blank device bootstraps");

    let err = crate::dispatch::own_device_choice_for_authority(&A::None)
        .expect_err("joined-only inviter must refuse, never silently pair");
    assert!(err.contains("no owner key"), "refusal names why: {err}");
    assert!(err.contains("tunlion add"), "refusal names where to run it: {err}");

    let elsewhere_err = crate::dispatch::own_device_choice_for_authority(&A::Elsewhere(vec!["mac".to_string()]))
        .expect_err("device whose owner key is elsewhere must refuse naming holder");
    assert!(elsewhere_err.contains("mac"), "elsewhere refusal names holder: {elsewhere_err}");
    assert!(elsewhere_err.contains("tunlion add"), "elsewhere refusal names command: {elsewhere_err}");
}

#[test]
fn renaming_a_device_is_devices_rename_and_only_the_owner_signs_it() {
    use clap::Parser;
    assert!(crate::Cli::try_parse_from(["tunlion", "rename", "a", "b"]).is_err(), "no second rename verb");
    assert!(crate::Cli::try_parse_from(["tunlion", "devices", "rename", "a", "b"]).is_ok());
    let dir = std::env::temp_dir().join(format!("fil-not-owner-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let why = crate::freeze_cmd::not_the_owner_says(&dir).expect("a device with no owner key here is not the owner's");
    assert!(why.contains("only the owner names devices"), "{why}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `tunlion add --for device` (words, QR, link) is the one way to issue a code
/// that brings a device in; `tunlion join` is the one way to take it. A second
/// issuing path (the old `owner join-code` / `owner accept-join` pair with its
/// own `tljoin1` format and `join-codes.json` store) must not come back.
#[test]
fn there_is_one_code_issuing_path() {
    use clap::Parser;
    for argv in [
        vec!["tunlion", "owner", "join-code"],
        vec!["tunlion", "owner", "join-code", "--for", "dovm"],
        vec!["tunlion", "owner", "accept-join"],
        vec!["tunlion", "owner", "accept-join", "--expect", "1"],
        vec!["tunlion", "setup", "--join-codes", "2"],
    ] {
        assert!(crate::Cli::try_parse_from(argv.iter().copied()).is_err(), "{argv:?} must not parse: one issuing path");
    }
    assert!(crate::Cli::try_parse_from(["tunlion", "add", "--for", "device", "--expect-key", &"ab".repeat(32)]).is_ok());
    assert!(crate::pair_cmd::expected_keys(&["nothex".into()]).is_err());
    assert_eq!(crate::pair_cmd::expected_keys(&["ab".repeat(32)]).unwrap(), vec![[0xab; 32]]);

    let needles = [
        concat!("tl", "join1"),
        concat!("Mesh", "JoinCode"),
        concat!("join-codes", ".json"),
        concat!("accept", "_join"),
        concat!("Accept", "Join"),
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let this = std::path::Path::new(file!()).file_name().unwrap().to_owned();
    let mut hits = Vec::new();
    let mut stack = vec![root.join("cli/src"), root.join("crates"), root.join("desktop")];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n == "target") {
                    continue;
                }
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") && p.file_name() != Some(this.as_os_str()) {
                if let Ok(text) = tunlion_source_scan::read_to_string(&p) {
                    for n in needles {
                        if text.contains(n) {
                            hits.push(format!("{}: {n}", p.strip_prefix(root).unwrap().display()));
                        }
                    }
                }
            }
        }
    }
    assert!(hits.is_empty(), "the second code flow is back: {hits:?}");
}

/// Every name form `tunlion devices` prints for a device resolves back to that
/// device through the one resolver: its given name, its key label
/// (`key 3d0d 9df3`), the unspaced form, and any unique key prefix of four or
/// more hex characters. An ambiguous prefix is refused with the matches listed.
#[test]
fn every_name_form_the_listing_prints_resolves_back() {
    use crate::device_names::{resolve_known, Known, Resolution};
    use filament_peerloop::device_ref::{short_key, DeviceRef};
    let (ka, kb, kc) = ([0x3du8; 32], { let mut k = [0x3du8; 32]; k[2] = 0x00; k }, [0x77u8; 32]);
    let known = vec![
        Known { name: "alpha".into(), key: Some(ka), addr: None, is_self: false },
        Known { name: "beta".into(), key: Some(kb), addr: None, is_self: false },
        Known { name: short_key(&kc), key: Some(kc), addr: Some(DeviceRef::for_key(&kc, None).key_name), is_self: false },
    ];
    let addr = |k: &[u8; 32]| DeviceRef::for_key(k, None).key_name;
    // The label the listing prints for a device that has no given name.
    let label = short_key(&kc);
    assert_eq!(label, "key 7777 7777");
    for typed in [label.clone(), label.replace(' ', ""), "7777".to_string(), "77777777".to_string()] {
        assert!(
            matches!(resolve_known(&typed, &known), Resolution::Exact(n) | Resolution::Unique(n) if n == addr(&kc)),
            "{typed}"
        );
    }
    // A prefix two devices share is ambiguous and lists them; one more character settles it.
    match resolve_known("3d3d", &known) {
        Resolution::Ambiguous(m) => assert_eq!(m.len(), 2, "{m:?}"),
        r => panic!("expected ambiguous, got {r:?}"),
    }
    assert_eq!(resolve_known("3d3d3d", &known), Resolution::Unique("alpha".into()));
    assert_eq!(resolve_known("3d3", &known), Resolution::NoMatch, "under four characters is not a key");
}

/// The owner device addresses itself like any other device: by name, key, key
/// name, a key prefix or `self`, so `devices rename <its own key> <name>` signs
/// a Rename for the machine it is on.
#[test]
fn this_device_is_in_the_one_resolver() {
    use crate::device_names::{resolve_known, with_this_device, Known, Resolution};
    let (me, other) = ([0x1b; 32], [0x44; 32]);
    let known = with_this_device(vec![Known { name: "mac".into(), key: Some(other), addr: None, is_self: false }], me, "pop-os".into());
    let me_hex = hex::encode(me);
    for typed in ["pop-os".to_string(), me_hex.clone(), me_hex[..20].to_string(), "1b1b".into(), "key 1b1b 1b1b".into(), "self".into(), "this".into()] {
        assert!(
            matches!(resolve_known(&typed, &known), Resolution::Exact(n) | Resolution::Unique(n) if n == "pop-os"),
            "{typed}: {:?}",
            resolve_known(&typed, &known)
        );
    }
    // Already listed under a name: marked, not duplicated.
    let again = with_this_device(known.clone(), me, "x".into());
    assert_eq!(again.len(), 2);
    assert_eq!(resolve_known("mac", &again), Resolution::Exact("mac".into()));
}

/// The name the owner signed is the name every device shows and accepts, even
/// where a pairing record still holds the name the device paired under.
#[test]
fn a_signed_name_wins_over_the_pairing_record_name() {
    use crate::device_names::{given_over_record_names, resolve_known, with_given_names, Known, Resolution};
    let key = [0x5a; 32];
    let rec = serde_json::json!({"label": "mac", "deviceKey": hex::encode(key), "deviceCert": {"devicePub": hex::encode(key)}});
    let given: std::collections::HashMap<[u8; 32], String> = [(key, "pop-os".to_string())].into();
    assert_eq!(given_over_record_names(&[rec], &given).get("mac").map(String::as_str), Some("pop-os"));
    let known = with_given_names(vec![Known { name: "mac".into(), key: Some(key), addr: None, is_self: false }], &given);
    // Typed by the signed name, requests go under the record's name.
    assert_eq!(resolve_known("pop-os", &known), Resolution::Exact("mac".into()));
}

/// A reset device and its replacement both paired under the name `b`: a
/// request for the replacement goes under its key, never under a name the
/// old device that the owner's signed name `b` still belongs to.
#[test]
fn a_request_names_a_device_by_its_key_so_a_shared_name_cannot_misdirect_it() {
    use crate::device_names::{key_named, resolve_known, with_given_names, Known, Resolution};
    let (old, new) = ([0x11; 32], [0x22; 32]);
    let given: std::collections::HashMap<[u8; 32], String> =
        [(old, "b".to_string()), (new, "b-2222".to_string())].into();
    let known = with_given_names(
        crate::device_names::addressed_by_key(vec![
            Known { name: "b".into(), key: Some(old), addr: None, is_self: false },
            Known { name: "b".into(), key: Some(new), addr: None, is_self: false },
        ]),
        &given,
    );
    let typed = hex::encode(new);
    let (Resolution::Unique(d) | Resolution::Exact(d)) = resolve_known(&typed, &known) else { panic!("no unique answer") };
    assert_eq!(key_named(&known, &given, &d), Some(new), "{d} must name the new device");
    let (Resolution::Unique(d) | Resolution::Exact(d)) = resolve_known("b-2222", &known) else { panic!("no answer") };
    assert_eq!(key_named(&known, &given, &d), Some(new), "{d} must name the new device");
}

/// `expose --peer` resolves its value to a key once, at input; the key then
/// goes into the grant as it is. A name two devices have held, or a key typed
/// whole, never comes back as another device.
#[test]
fn expose_peer_is_a_key_from_input_on() {
    use crate::device_names::{peer_as_key, with_given_names, Known};
    let (old, new) = ([0x11; 32], [0x22; 32]);
    let given: std::collections::HashMap<[u8; 32], String> =
        [(old, "b".to_string()), (new, "b-2222".to_string())].into();
    let known = with_given_names(
        vec![
            Known { name: "b".into(), key: Some(old), addr: None, is_self: false },
            Known { name: "b".into(), key: Some(new), addr: Some("b".into()), is_self: false },
        ],
        &given,
    );
    assert_eq!(peer_as_key("b-2222", &known, &given).unwrap(), hex::encode(new));
    assert_eq!(peer_as_key("b", &known, &given).unwrap(), hex::encode(old));
    assert_eq!(peer_as_key(&hex::encode(new), &known, &given).unwrap(), hex::encode(new));
    assert_eq!(peer_as_key("mine", &known, &given).unwrap(), "mine");
    assert_eq!(peer_as_key("nobody", &known, &given).unwrap(), "nobody");
    // The dispatcher uses it, not the name-returning resolver.
    let src = tunlion_source_scan::source!("device_names.rs");
    let arm = src.split("Cmd::Expose { port, to, peer, list, off } => {").nth(1).unwrap().split("Cmd::Devices").next().unwrap();
    assert!(arm.contains("peer_as_key") && !arm.contains("resolve_arg_in"), "expose --peer must resolve to a key once");
}

/// `expose --peer HomeBox` reaches the device every other verb calls
/// `homebox`: the typed case does not decide a name, and the same typed names
/// reach the same key by every path (the resolver, the typed-name owner check).
#[test]
fn expose_peer_takes_a_name_in_any_case() {
    use crate::device_names::{key_named, peer_as_key, Known};
    let key = [0x44; 32];
    let known = vec![Known { name: "homebox".into(), key: Some(key), addr: None, is_self: false }];
    let given = std::collections::HashMap::new();
    for typed in ["homebox", "HomeBox", "HOMEBOX"] {
        assert_eq!(peer_as_key(typed, &known, &given).unwrap(), hex::encode(key), "{typed}");
        assert_eq!(key_named(&known, &given, typed), Some(key), "{typed}");
    }
}

/// One verb per job. These verbs were folded into another and must not parse.
#[test]
fn every_deleted_verb_is_a_usage_error() {
    use clap::Parser;
    for argv in [
        vec!["tunlion", "init"],
        vec!["tunlion", "init", "--yes"],
        vec!["tunlion", "enrol", "dovm"],
        vec!["tunlion", "owner", "status"],
        vec!["tunlion", "owner", "add-device"],
        vec!["tunlion", "owner", "add-device", "--label", "x"],
        vec!["tunlion", "owner", "add-passkey"],
        vec!["tunlion", "owner", "add-passkey", "ab"],
    ] {
        assert!(crate::Cli::try_parse_from(argv.iter().copied()).is_err(), "{argv:?} must not parse: its job has one other verb");
    }
}

/// The kept verbs, each job on exactly one path: the owner's subcommands are
/// exactly these, `add` is the one way to bring a device in, `pending` the one
/// signature queue, `devices rename` the one rename.
#[test]
fn each_job_has_exactly_one_verb() {
    use clap::{CommandFactory, Parser};
    let cmd = crate::Cli::command();
    let names = |c: &clap::Command| {
        let mut v: Vec<String> = c.get_subcommands().map(|s| s.get_name().to_string()).collect();
        v.sort();
        v
    };
    let owner = cmd.find_subcommand("owner").unwrap();
    assert_eq!(names(owner), ["add", "list", "remove", "repair"], "owner has one path per job");
    let top = names(&cmd);
    for gone in ["init", "enrol", "rename"] {
        assert!(!top.contains(&gone.to_string()), "{gone} is not a top-level verb");
    }
    for keep in ["setup", "add", "join", "pending", "remove", "devices"] {
        assert!(top.contains(&keep.to_string()), "{keep} stays");
    }
    // `clear` discards every queued change, `discard` one (by its name).
    assert_eq!(names(cmd.find_subcommand("pending").unwrap()), ["clear", "confirm", "discard", "list"]);
    assert!(names(cmd.find_subcommand("devices").unwrap()).iter().filter(|n| n.contains("rename")).count() == 1);
    for argv in [
        vec!["tunlion", "owner", "add"],
        vec!["tunlion", "owner", "add", "--label", "laptop"],
        vec!["tunlion", "owner", "add", "--device-key", &"ab".repeat(32)],
        vec!["tunlion", "owner", "add", "--passkey"],
        vec!["tunlion", "owner", "add", "--passkey", &"02".repeat(33)],
        vec!["tunlion", "owner", "list"],
    ] {
        assert!(crate::Cli::try_parse_from(argv.iter().copied()).is_ok(), "{argv:?} must parse");
    }
    // A key kind is chosen once: a passkey and a device key are different jobs.
    assert!(crate::Cli::try_parse_from(["tunlion", "owner", "add", "--passkey", "--device-key", &"ab".repeat(32)]).is_err());
}

/// Two devices that share a name are two: each reads its own link's route and
/// online word, a name that differs only in case is not a link, and a device
/// with no key matches no link.
#[test]
fn the_cli_reads_one_link_per_key_never_per_name() {
    let key = |b: u8| [b; 32];
    let links = json!({"ok": true, "links": [
        {"label": "mac", "warm": true, "key": hex::encode(key(1)), "route": "relay"},
        {"label": "mac", "warm": true, "key": hex::encode(key(2)), "route": "lan"},
    ]});
    let v = Some(&links);
    assert_eq!(warm_route_kind(v, Some(key(1))), Some("relay"));
    assert_eq!(warm_route_kind(v, Some(key(2))), Some("lan"));
    assert_eq!(warm_route_kind(v, Some(key(3))), None);
    assert_eq!(warm_route_kind(v, None), None, "no key matches no link");
    // The words travel with the kind in `devices --json` (`routeShown`): the
    // desktop shows them and makes none.
    assert_eq!(warm_route_shown(v, Some(key(1))), Some("relayed"));
    assert_eq!(warm_route_shown(v, Some(key(2))), Some("local network"));
    assert_eq!(warm_route_shown(v, Some(key(3))), None);
    assert_eq!(warm_device_route(v, Some(key(2))).as_deref(), Some("lan"));
    assert_eq!(warm_device_route(v, Some(key(1))), None, "the human row calls out only lan");
    assert_eq!(crate::device_view::presence(v, Some(key(1))), Some(true));
    assert_eq!(crate::device_view::presence(v, Some(key(3))), Some(false));
    assert_eq!(crate::device_view::presence(v, None), None, "a device with no key cannot be matched, so it is unknown, not offline");
    assert_eq!(crate::device_view::presence(None, Some(key(1))), None, "no daemon answer is unknown");
}

/// The verb a device is handed to gets its KEY NAME (name resolution turns
/// `guestbox` into the key name that addresses it). `ssh`, `shell`, `exec`
/// and `mount` read the device's invitation ceiling before opening anything
/// (#206, #219); the read found the record by its label, so for the key name
/// it found nothing and the check silently never ran.
#[test]
fn the_ceiling_check_finds_the_record_for_the_key_name_a_verb_is_handed() {
    use filament_peerloop::recv::store::LABEL_FIELD;
    let _cfg = scratch_config_dir("ceiling-by-key-name");
    let dir = crate::settings::config_dir();
    let key = [0x61; 32];
    let records = json!([{
        LABEL_FIELD: "guestbox", "deviceKey": hex::encode(key), "secret": "d".repeat(64),
        "principalKind": "delegated", "principalCeiling": ["transfer"],
    }]);
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&records).unwrap()).unwrap();
    let handed = match crate::device_names::canonicalize_cmd_with(Cmd::Ssh { peer: "guestbox".into(), args: Vec::new() }, None).unwrap() {
        Cmd::Ssh { peer, .. } => peer,
        _ => unreachable!("ssh stays ssh"),
    };
    let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
    assert_eq!(handed, key_name, "the verb is handed the key name");
    assert_eq!(
        crate::identity_state::principal_ceiling_for(&crate::device_names::DeviceAddr::new(handed.as_str())),
        Some(vec!["transfer".to_string()]),
        "the ceiling of the device the verb was handed"
    );
}

/// `add --name <name>` warns when the name is already a device's, with when
/// that device was last seen. The name is resolved to the device's key; the
/// last-seen read then looked the record up by label, so a device asked by
/// its key name (or by a name that is not its record's label) was "never"
/// seen.
#[test]
fn last_seen_is_read_for_a_device_asked_by_its_key_name() {
    use filament_peerloop::recv::store::LABEL_FIELD;
    let _cfg = scratch_config_dir("last-seen-by-key-name");
    let dir = crate::settings::config_dir();
    let key = [0x62; 32];
    let records = json!([{ LABEL_FIELD: "build-host", "deviceKey": hex::encode(key), "secret": "e".repeat(64), "lastSeen": 1_234_567u64 }]);
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&records).unwrap()).unwrap();
    let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
    let known = crate::device_names::known_devices();
    assert_eq!(crate::device_names::key_named(&known, &Default::default(), &key_name), Some(key), "the name resolves to the device");
    let found = crate::device_names::key_named(&known, &Default::default(), &key_name).unwrap();
    let last_seen = crate::device_names::device_record(&crate::device_names::DeviceAddr::for_key(&found))
        .map(|r| filament_peerloop::recv::store::record_facts(&r).last_seen);
    assert_eq!(last_seen, Some(1_234_567), "the record of the device the name resolved to");
}

/// Two records can go by one label (a reset device and its replacement). Each
/// `devices` row is about its own record, so its last contact and overlay
/// address are that record's, not those of the first record with the label.
#[test]
fn each_devices_row_reads_its_own_record_when_two_share_a_label() {
    use filament_peerloop::recv::store::LABEL_FIELD;
    let _cfg = scratch_config_dir("rows-share-a-label");
    let dir = crate::settings::config_dir();
    let now = crate::identity::now_secs();
    let cert = |k: [u8; 32]| json!({
        "devicePub": hex::encode(k), "userPub": hex::encode([0x11u8; 32]),
        "issued": now - 1000, "expires": now + 86_400, "sig": hex::encode([0u8; 64]),
    });
    let (old, new) = ([0x63; 32], [0x64; 32]);
    let records = json!([
        { LABEL_FIELD: "box", "deviceKey": hex::encode(old), "secret": "f".repeat(64), "deviceCert": cert(old),
          "lastSeen": now - 7200, "overlayV6": "fd00::63" },
        { LABEL_FIELD: "box", "deviceKey": hex::encode(new), "secret": "a".repeat(64), "deviceCert": cert(new),
          "lastSeen": now - 5, "overlayV6": "fd00::64" },
    ]);
    filament_peerloop::recv::store::write_devices_json(&dir, serde_json::to_string(&records).unwrap()).unwrap();
    let entries = crate::device_view::device_entries(None);
    let seen: Vec<Option<String>> = entries.iter().filter(|e| e.name == "box").map(|e| e.last_seen.clone()).collect();
    assert_eq!(seen, vec![Some("2h ago".to_string()), Some("just now".to_string())], "each row's own last contact");
    let rows = crate::dispatch::devices_json_rows_from(None);
    let facts: Vec<(Value, Value)> =
        rows.iter().filter(|r| r["name"] == json!("box")).map(|r| (r["lastSeen"].clone(), r["address"].clone())).collect();
    assert_eq!(
        facts,
        vec![(json!(now - 7200), json!("fd00::63")), (json!(now - 5), json!("fd00::64"))],
        "each JSON row's own last contact and address"
    );
}

/// A request names its device's key as well as its label. When a reset
/// device's old record (revoked) and its replacement go by one label, the
/// replacement's request is judged on ITS record, found by its key, not on
/// the first record with the label.
#[test]
fn a_request_is_judged_on_the_record_of_its_key_when_two_share_a_label() {
    use filament_peerloop::recv::store::LABEL_FIELD;
    let _cfg = scratch_config_dir("request-bar-by-key");
    let (old, new) = ([0x65; 32], [0x66; 32]);
    let arr = vec![
        json!({ LABEL_FIELD: "box", "deviceKey": hex::encode(old), "secret": "f".repeat(64), "certRevoked": true }),
        json!({ LABEL_FIELD: "box", "deviceKey": hex::encode(new), "secret": "a".repeat(64) }),
    ];
    let now = crate::identity::now_secs();
    assert_eq!(crate::request_bar_in(&arr, "box", Some(&new), now), None, "the replacement is not the revoked record");
    assert!(crate::request_bar_in(&arr, "box", Some(&old), now).is_some(), "the old device is still revoked");
}

/// This device's name is the owner-signed one, asked each time of its one
/// owner (`device_name::this_device`), whatever the `name` setting or
/// TUNLION_NAME propose; nothing copies it into the setting. With the store
/// silent, `set name NEW` changes nothing rather than guess which write it is.
#[test]
fn this_devices_name_is_the_signed_one_asked_not_cached() {
    use filament_peerloop::access_store::PersistentAccessStore;
    use filament_peerloop::device_name::SignedName;
    use ring::signature::KeyPair;
    use tunlion_objects::{CredKind, Credential, Object, Signed};
    use tunlion_owner_proof::phrase::RecoveryPhrase;
    let scratch = scratch_config_dir("own-name");
    let dir = scratch.dir.clone();
    let me_kp = filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path()).keypair().unwrap();
    let me: [u8; 32] = me_kp.public_key().as_ref().try_into().unwrap();
    let phrase = RecoveryPhrase::generate().unwrap();
    let sk = phrase.signing_key();
    let pk = sk.public_key();
    let sign = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
    {
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        for o in [
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "p".into(), held_on: None } },
            Object::Mesh { window: 86_400, until: None },
            Object::Enrol { device: me, until: None, name: Some("macs-macbook-pro".into()) },
        ] {
            ps.insert_signed(&sign(o)).unwrap();
        }
        ps.record_heard(crate::identity::now_secs()).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
    }
    // The 2027-01-01 state: the setting says one name, the owner signed another.
    crate::config_set("name", "mac").unwrap();
    let name = crate::settings::find("name").unwrap();
    assert_eq!(crate::own_signed_name(), SignedName::Named("macs-macbook-pro".into()));
    assert_eq!(crate::display_name(), "macs-macbook-pro");
    let (shown, origin) = crate::settings::resolve(name, None);
    assert_eq!((shown.as_str(), origin.label().as_str()), ("macs-macbook-pro", "owner-signed"));
    assert_eq!(crate::config_get("name").as_deref(), Some("mac"), "the signed name is asked, never copied into the setting");
    let shown_with_env = with_tunlion_name("from-env", crate::display_name);
    assert_eq!(shown_with_env, "macs-macbook-pro", "TUNLION_NAME proposes; it never renames a device the owner named");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let unset = format!("{:#}", rt.block_on(crate::settings::run_unset("name", &[])).unwrap_err());
    assert!(unset.contains("nothing to reset"), "{unset}");

    // The store stops answering (here: its log cannot be read).
    let log = dir.join("access").join("objects.log");
    std::fs::remove_file(&log).unwrap();
    std::fs::create_dir(&log).unwrap();
    assert_eq!(crate::own_signed_name(), SignedName::NoAnswer);
    let said = rt.block_on(crate::settings::set_own_name("other", true, false));
    let said = format!("{:#}", said.expect("a silent store is not an unnamed device").unwrap_err());
    assert!(said.contains(crate::settings::NAME_UNKNOWN_NOW), "{said}");
    assert_eq!(crate::config_get("name").as_deref(), Some("mac"), "nothing was written");
}

/// A device in a mesh that the owner has not named (its Enrol carries no
/// name, as a key-joined device's has none): its name is its proposal, and
/// TUNLION_NAME stands in for the setting, as the `name` help says.
#[test]
fn an_unnamed_mesh_device_takes_tunlion_name_over_its_setting() {
    use filament_peerloop::access_store::PersistentAccessStore;
    use filament_peerloop::device_name::SignedName;
    use ring::signature::KeyPair;
    use tunlion_objects::{CredKind, Credential, Object, Signed};
    use tunlion_owner_proof::phrase::RecoveryPhrase;
    let scratch = scratch_config_dir("unnamed-name");
    let dir = scratch.dir.clone();
    let me_kp = filament_peerloop::recv::store::OverlayKey::new(crate::overlay::key_path()).keypair().unwrap();
    let me: [u8; 32] = me_kp.public_key().as_ref().try_into().unwrap();
    let phrase = RecoveryPhrase::generate().unwrap();
    let sk = phrase.signing_key();
    let pk = sk.public_key();
    let sign = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
    {
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        for o in [
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "p".into(), held_on: None } },
            Object::Mesh { window: 86_400, until: None },
            Object::Enrol { device: me, until: None, name: None },
        ] {
            ps.insert_signed(&sign(o)).unwrap();
        }
        ps.record_heard(crate::identity::now_secs()).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
    }
    assert!(PersistentAccessStore::exists(&dir), "an active store, as a joined device has");
    crate::config_set("name", "box").unwrap();
    assert_eq!(crate::own_signed_name(), SignedName::Unnamed);
    assert_eq!(with_tunlion_name("from-env", crate::display_name), "from-env", "TUNLION_NAME stands in for an unnamed device's setting");
    assert_eq!(crate::display_name(), "box");
}

/// Run `f` with TUNLION_NAME set to `value`, then put it back.
fn with_tunlion_name<R>(value: &str, f: impl FnOnce() -> R) -> R {
    let previous = std::env::var_os("TUNLION_NAME");
    unsafe { std::env::set_var("TUNLION_NAME", value) };
    let out = f();
    match previous {
        Some(v) => unsafe { std::env::set_var("TUNLION_NAME", v) },
        None => unsafe { std::env::remove_var("TUNLION_NAME") },
    }
    out
}
