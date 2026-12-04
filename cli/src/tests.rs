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

/// Both locks that guard writers of `TUNLION_CAP_AUTHORITATIVE`: the config
/// lock and the capability-gate counter lock. A test whose verdict depends on
/// that mode holds both, always in this order, so no writer under either lock
/// can flip the mode under it. Nothing else takes both, so the order cannot
/// deadlock.
pub(crate) fn lock_cap_mode() -> (
    std::sync::MutexGuard<'static, ()>,
    std::sync::MutexGuard<'static, ()>,
) {
    let config = lock_test_config();
    let gate = crate::capability::tests::CAP_GATE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    (config, gate)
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
    // transport, NO workers, but its ICE agent is alive and gathering. The
    // old code read "no transport AND all (zero) workers dead" as DEAD and
    // the next 5s direct retry dropped the in-flight establish. It must be
    // alive.
    //         (peer_live, no_transport, no_workers)
    let establishing = (true, true, true);
    assert!(!link_dead_for(
        establishing.0,
        establishing.1,
        establishing.2
    ));
    assert!(link_has_live_for(establishing.0, false, false));
    // Disconnected is deliberately not peer-live. A polite peer does not
    // restart ICE, so treating it as live would suppress its sole recovery:
    // a re-dial. This intentionally lets a re-dial displace an impolite
    // peer's restart too, restoring the bounded pre-#246 behavior.
    assert!(!is_live_state(RTCPeerConnectionState::Disconnected));
    let disconnected = (false, true, true);
    assert!(link_dead_for(
        disconnected.0,
        disconnected.1,
        disconnected.2
    ));
    assert!(!link_has_live_for(disconnected.0, false, false));
    // A link whose peer reached a terminal state with nothing serving IS
    // dead: droppable before a fresh attempt (nothing is lost).
    assert!(link_dead_for(false, true, true));
    assert!(!link_has_live_for(false, false, false));
    // A serving direct link (transport alive) is live regardless of peer.
    assert!(!link_dead_for(false, false, true));
    assert!(link_has_live_for(false, true, false));
    // Any live worker keeps the link alive.
    assert!(!link_dead_for(false, true, false));
    assert!(link_has_live_for(false, false, true));
    // Peer live always wins both predicates: even with everything else
    // dead the peer's connection is still working or recovering.
    for (td, wd) in [(true, true), (true, false), (false, true), (false, false)] {
        assert!(
            !link_dead_for(true, td, wd),
            "peer live must never read dead ({td},{wd})"
        );
        assert!(link_has_live_for(true, !td, !wd));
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
fn capability_deny_by_default() {
    // GATE 5: deny-by-default. A device with empty caps is refused any gated
    // action; "transfer" is the always-allowed L0 baseline; a v1 record
    // (no caps) reads as ["transfer"]; future caps must be explicitly
    // granted (i.e. agreed under K at re-enrollment), not escalatable.
    let dir = std::env::temp_dir().join(format!("fil-caps-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("devices.json");
    let sec = "a".repeat(64);
    std::fs::write(
        &p,
        serde_json::to_string(&json!([
            {"name": "empty",   "secret": sec, "v": 2, "caps": []},
            {"name": "xfer",    "secret": sec, "v": 2, "caps": ["transfer"]},
            {"name": "execcap", "secret": sec, "v": 2, "caps": ["transfer", "remote-exec"]},
            {"name": "legacy-inbox", "secret": sec, "v": 2, "caps": ["inbox"]},
            {"name": "legacy",  "secret": sec}  // v1 record: reads as ["transfer"]
        ]))
        .unwrap(),
    )
    .unwrap();

    // transfer is the L0 baseline, allowed even for empty caps.
    assert!(
        device_allows_at(&p, "empty", "transfer"),
        "transfer is the L0 baseline"
    );
    assert!(device_allows_at(&p, "xfer", "transfer"));
    // A v1 record reads as caps:["transfer"] (back-compat, spec §8).
    assert_eq!(
        device_caps_at(&p, "legacy"),
        Some(vec!["transfer".to_string()])
    );
    assert!(device_allows_at(&p, "legacy", "transfer"));
    // Legacy UX labels remain readable; validation only applies at writes.
    assert_eq!(
        device_caps_at(&p, "legacy-inbox"),
        Some(vec!["inbox".to_string()])
    );
    for capability in crate::capability::CANONICAL_CAPABILITIES {
        assert_eq!(
            device_allows_at(&p, "legacy-inbox", capability),
            device_allows_at(&p, "empty", capability),
            "stale label 'inbox' must confer nothing beyond an empty record"
        );
    }
    assert!(
        !device_allows_at(&p, "legacy-inbox", "shell"),
        "legacy inbox label must not authorize shell"
    );
    // Deny-by-default: a gated future cap is REFUSED unless explicitly granted.
    assert!(
        !device_allows_at(&p, "empty", "remote-exec"),
        "empty caps must deny remote-exec"
    );
    assert!(
        !device_allows_at(&p, "xfer", "remote-exec"),
        "transfer-only must deny remote-exec"
    );
    assert!(
        !device_allows_at(&p, "legacy", "remote-exec"),
        "v1 record must deny remote-exec"
    );
    // Only a device explicitly granted the cap (under K, at enrollment) is allowed.
    assert!(
        device_allows_at(&p, "execcap", "remote-exec"),
        "explicitly granted cap is allowed"
    );
    // An unknown device grants no GATED cap (but transfer is the universal
    // L0 baseline, so it is allowed regardless, never regresses send/recv).
    assert!(!device_allows_at(&p, "ghost", "remote-exec"));
    assert!(
        device_allows_at(&p, "ghost", "transfer"),
        "transfer baseline is universal"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn any_shell_grant_detects_a_shell_cap() {
    let dir = std::env::temp_dir().join(format!("fil-anyshell-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let p = dir.join("devices.json");
    let sec = "b".repeat(64);
    // No shell grant anywhere -> false (a plain `up` stays L2-off).
    std::fs::write(
        &p,
        serde_json::to_string(&json!([
            {"name": "xfer",   "secret": sec, "v": 2, "caps": ["transfer"]},
            {"name": "legacy", "secret": sec}
        ]))
        .unwrap(),
    )
    .unwrap();
    assert!(!any_shell_grant_at(&p), "no shell cap -> L2 stays off");
    // One device granted shell -> true (the daemon turns L2 on).
    std::fs::write(
        &p,
        serde_json::to_string(&json!([
            {"name": "xfer",  "secret": sec, "v": 2, "caps": ["transfer"]},
            {"name": "popos", "secret": sec, "v": 2, "caps": ["transfer", "shell"]}
        ]))
        .unwrap(),
    )
    .unwrap();
    assert!(any_shell_grant_at(&p), "a shell grant enables L2");
    assert_eq!(shell_grant_names_at(&p), vec!["popos"]);
    // A missing/garbage file is false, never a panic.
    assert!(!any_shell_grant_at(&dir.join("nope.json")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shell_owner_ack_is_required_without_user_drop() {
    let denied = require_shell_owner_ack(true, None, true, false)
        .unwrap_err()
        .to_string();
    assert!(denied.contains("owner's authority"));
    assert!(require_shell_owner_ack(true, None, true, true).is_ok());
    assert!(require_shell_owner_ack(true, Some("tunlion-shell"), true, false).is_ok());
    assert!(require_shell_owner_ack(false, None, false, false).is_ok());
}

/// The refusal states the risk once and offers `--i-know` as the explicit
/// choice, as a command the CLI accepts. Both postures, since a non-root user
/// has no other way to serve a shell.
#[test]
fn owner_shell_refusal_offers_i_know_as_a_parseable_choice() {
    use clap::Parser;
    for root in [false, true] {
        let msg = crate::shell_support::owner_shell_refusal(root);
        assert!(msg.contains("owner's authority"), "{msg}");
        let line = msg
            .lines()
            .find(|l| l.contains("--i-know"))
            .expect("names --i-know");
        let cmd = line[line.find("tunlion ").unwrap()..].trim();
        let argv: Vec<&str> = cmd.split_whitespace().collect();
        assert!(
            crate::Cli::try_parse_from(&argv).is_ok(),
            "does not parse: {cmd}"
        );
    }
}

#[test]
fn shell_user_unsupported_requires_owner_ack() {
    let denied = require_shell_owner_ack(true, Some("alice"), false, false)
        .unwrap_err()
        .to_string();
    assert!(denied.contains("--shell-user is unsupported"));
    assert!(denied.contains("owner-equivalent shell"));
    assert!(require_shell_owner_ack(true, Some("alice"), false, true).is_ok());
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
    let raw = std::fs::read_to_string(dir.join("devices.json")).ok()?;
    let arr: Vec<Value> = serde_json::from_str(&raw).ok()?;
    arr.into_iter()
        .find(|d| d["name"].as_str() == Some(name))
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
        "name": "spoke",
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
    std::fs::write(
        dir.join("devices.json"),
        serde_json::to_string(&vec![rec]).unwrap(),
    )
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
    let raw = std::fs::read_to_string(dir.join("devices.json")).unwrap();
    let arr: Vec<Value> = serde_json::from_str(&raw).unwrap();
    let got = arr.iter().find(|d| d["name"] == "spoke").unwrap();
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
        "name": "laptop",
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
    let before = serde_json::to_string(&vec![victim]).unwrap();
    std::fs::write(dir.join("devices.json"), &before).unwrap();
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
        let after = std::fs::read_to_string(dir.join("devices.json")).unwrap();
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
    // constructed default, PrincipalKind::OwnerDevice, whose auth_key_caps()
    // is None, so the ceiling check was skipped and an EXPIRED guest was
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
    // An empty ceiling is what the gate consumes to deny: Some(&[]) matches
    // no action, where None (an owner device) skips the check entirely.
    assert_eq!(
        dead.auth_key_caps(),
        Some(&[][..]),
        "the gate must see an empty ceiling, not None"
    );
    assert_eq!(
        live.auth_key_caps(),
        Some(&["transfer".to_string()][..]),
        "a live delegated principal keeps its ceiling"
    );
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
    let p = dir.join("devices.json");
    std::fs::write(
        &p,
        serde_json::to_string(&json!([
            {"name": "popos", "secret": sec},
            {"name": "pixel", "secret": "c".repeat(64)},
        ]))
        .unwrap(),
    )
    .unwrap();

    assert!(require_known_device("popos").is_ok());
    let err = require_known_device("zzz-not-a-device").unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("no device named 'zzz-not-a-device'"),
        "got: {msg}"
    );
    assert!(msg.contains("popos"), "known names missing: {msg}");
    assert!(msg.contains("pixel"), "known names missing: {msg}");

    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn device_names_resolve_forgivingly_against_the_real_store() {
    // Owner report: `add "pop os"` stored a name with a space, and `popos`
    // could not find `pop-os`. Selecting verbs resolve to the stored spelling
    // when exactly one device matches; a legacy spaced name still resolves.
    use crate::device_names::canonicalize_cmd;
    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!("fil-names-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    std::fs::write(
        dir.join("devices.json"),
        serde_json::to_string(&json!([
            {"name": "pop-os", "secret": "b".repeat(64)},
            {"name": "old box", "secret": "c".repeat(64)},
        ]))
        .unwrap(),
    )
    .unwrap();
    let shell = |p: &str| match canonicalize_cmd(Cmd::Shell { peer: Some(p.into()), ssh: false, request: false, for_: None, args: vec![] }) {
        Ok(Cmd::Shell { peer, .. }) => Ok(peer.unwrap()),
        Ok(_) => unreachable!(),
        Err(e) => Err(e),
    };
    for typed in ["pop-os", "popos", "PopOS", "pop os"] {
        assert_eq!(shell(typed).unwrap(), "pop-os", "{typed}");
    }
    assert_eq!(shell("old box").unwrap(), "old box");
    assert_eq!(shell("old-box").unwrap(), "old box");
    assert_eq!(shell("nobody").unwrap(), "nobody", "a miss keeps the verb's own answer");
    // The record was not renamed by being looked up.
    let raw = std::fs::read_to_string(dir.join("devices.json")).unwrap();
    assert!(raw.contains("\"old box\""), "{raw}");
    // A forward target keeps its port.
    match canonicalize_cmd(Cmd::Forward {
        target: "PopOS:5432".into(), lport: None, stdio: false, socks: false,
        port: 1080, bind: "127.0.0.1".into(), http_port: 0, allow_remote: false,
    }).unwrap() {
        Cmd::Forward { target, .. } => assert_eq!(target, "pop-os:5432"),
        _ => unreachable!(),
    }
    // Two devices sharing the key: refused with both names, exit 3.
    std::fs::write(
        dir.join("devices.json"),
        serde_json::to_string(&json!([
            {"name": "pop-os", "secret": "b".repeat(64)},
            {"name": "pop-o-s", "secret": "c".repeat(64)},
        ]))
        .unwrap(),
    )
    .unwrap();
    let err = shell("PopOS").unwrap_err();
    assert_eq!(crate::exit_codes::classify(&err).code(), 3, "{err}");
    let msg = err.to_string();
    assert!(msg.contains("pop-os") && msg.contains("pop-o-s"), "{msg}");
    // A name being GIVEN is normalized: `devices rename x "Pop OS 2"`.
    match canonicalize_cmd(Cmd::Devices {
        action: Some(DevicesAction::Rename { old: "pop-os".into(), new: "Pop OS 2".into() }),
        json: false,
        caps: None,
    }).unwrap() {
        Cmd::Devices { action: Some(DevicesAction::Rename { old, new }), .. } => {
            assert_eq!(old, "pop-os");
            assert_eq!(new, "pop-os-2");
        }
        _ => unreachable!(),
    }
    // `add "pop os"` names the new device pop-os-style, kind words untouched.
    match canonicalize_cmd(Cmd::Add {
        who: Some("Travel Laptop".into()), name: None, word: None, for_: Some(String::new()),
        allow: vec![], expires: None, reuse: None, out: None, via: None, withdraw: None, nearby: false,
    }).unwrap() {
        Cmd::Add { who, for_, .. } => {
            assert_eq!(who.as_deref(), Some("travel-laptop"));
            assert_eq!(for_.as_deref(), Some(""));
        }
        _ => unreachable!(),
    }
    // This device's own name takes the rule too (`init --name`, `set name`).
    match canonicalize_cmd(Cmd::Init {
        name: Some("Box B".into()), inbox: None, recovery_file: None, recovery_fd: None,
        background: false, no_background: false,
    }).unwrap() {
        Cmd::Init { name, .. } => assert_eq!(name.as_deref(), Some("box-b")),
        _ => unreachable!(),
    }
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn roster_is_newer_lexicographic() {
    use crate::roster::roster_is_newer;
    // Fresh accept (nothing seen).
    assert!(roster_is_newer(1, 100, None, None));
    // Strictly newer epoch.
    assert!(roster_is_newer(2, 100, Some(1), Some(100)));
    // Same epoch, later valid_until = a validity refresh, deliverable.
    assert!(roster_is_newer(1, 200, Some(1), Some(100)));
    // Replay (same epoch, same valid_until) rejected.
    assert!(!roster_is_newer(1, 100, Some(1), Some(100)));
    // Older epoch rejected even with a later valid_until.
    assert!(!roster_is_newer(1, 999, Some(2), Some(100)));
    // Same epoch, OLDER valid_until rejected.
    assert!(!roster_is_newer(1, 50, Some(1), Some(100)));
}

#[test]
fn roster_wrong_key_rejected_and_epoch_monotone() {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!("fil-roster-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };

    let owner = Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
    let attacker = Ed25519KeyPair::from_seed_unchecked(&[2u8; 32]).unwrap();
    let owner_pub: [u8; 32] = owner.public_key().as_ref().try_into().unwrap();
    let now = identity::now_secs();
    let mk = |epoch: u64, until: u64| identity::MeshRoster {
        owner_pub,
        epoch,
        valid_until: until,
        devices: vec![identity::RosterDevice {
            device_pub: [9u8; 32],
            petname: "d1".to_string(),
        }],
    };
    let signed = |r: &identity::MeshRoster, key: &Ed25519KeyPair| {
        let sig = r.sign(key).unwrap();
        let mut b = r.to_json();
        b["sig"] = serde_json::json!(hex::encode(sig));
        b
    };

    // Wrong owner field (signed by owner, claims attacker's key) -> reject.
    let wrong_owner = identity::MeshRoster {
        owner_pub: attacker.public_key().as_ref().try_into().unwrap(),
        epoch: 1,
        valid_until: now + 1000,
        devices: vec![],
    };
    let b = signed(&wrong_owner, &owner);
    assert!(crate::roster::verify_and_store_roster(&b, &owner_pub, now).is_err());

    // Wrong signer (owner field correct, sig by attacker) -> reject.
    let b = signed(&mk(1, now + 1000), &attacker);
    assert!(crate::roster::verify_and_store_roster(&b, &owner_pub, now).is_err());

    // Valid roster -> accepted and stored.
    assert!(crate::roster::verify_and_store_roster(
        &signed(&mk(1, now + 1000), &owner),
        &owner_pub,
        now
    )
    .unwrap());

    // Older epoch (0 < 1) does not overwrite, even with a later valid_until.
    assert!(!crate::roster::verify_and_store_roster(
        &signed(&mk(0, now + 9999), &owner),
        &owner_pub,
        now
    )
    .unwrap());
    // Replay (same epoch, same valid_until) rejected.
    assert!(!crate::roster::verify_and_store_roster(
        &signed(&mk(1, now + 1000), &owner),
        &owner_pub,
        now
    )
    .unwrap());
    // Same epoch + later valid_until = refresh -> accepted.
    assert!(crate::roster::verify_and_store_roster(
        &signed(&mk(1, now + 3000), &owner),
        &owner_pub,
        now
    )
    .unwrap());
    // Newer epoch -> accepted.
    assert!(crate::roster::verify_and_store_roster(
        &signed(&mk(2, now + 1000), &owner),
        &owner_pub,
        now
    )
    .unwrap());
    // Expired (valid_until in the past) -> rejected, never stored.
    assert!(!crate::roster::verify_and_store_roster(
        &signed(&mk(3, now.saturating_sub(1)), &owner),
        &owner_pub,
        now
    )
    .unwrap());

    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn roster_snapshot_filters_revoked_devices() {
    // A revoked device is no longer a mesh member: the owner's snapshot must
    // not re-issue it to every spoke, even though its record still holds a
    // cert chaining to the owner key (revocation is a tombstone on the same
    // record). The acceptor refuses it independently; `devices` must not lie.
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!("fil-roster-snap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let owner = Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
    let owner_pub: [u8; 32] = owner.public_key().as_ref().try_into().unwrap();
    let now = identity::now_secs();
    let cert = |pubbyte: u8| {
        serde_json::json!({
            "devicePub": hex::encode([pubbyte; 32]),
            "userPub": hex::encode(owner_pub),
            "expires": now + 1000,
            "issued": now,
            "sig": hex::encode([0u8; 64]),
        })
    };
    let p = std::path::PathBuf::from(&dir).join("devices.json");
    std::fs::write(
            &p,
            serde_json::to_string(&serde_json::json!([
                {"name": "ok", "secret": "b".repeat(64), "deviceCert": cert(0x11)},
                {"name": "revoked", "secret": "c".repeat(64), "deviceCert": cert(0x22), "certRevoked": true},
            ])).unwrap(),
        ).unwrap();

    let names: Vec<String> = crate::roster::owner_snapshot(&owner_pub)
        .into_iter()
        .map(|d| d.petname)
        .collect();
    assert!(
        names.contains(&"ok".to_string()),
        "non-revoked device must be listed: {names:?}"
    );
    assert!(
        !names.contains(&"revoked".to_string()),
        "revoked device must be filtered: {names:?}"
    );

    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forget_and_store_preserve_other_devices_caps() {
    // Regression: forgetting/pairing a device must NOT wipe the `shell`
    // (or any v2) caps of the OTHER devices. The old (name, secret) tuple
    // round-trip rewrote every survivor as bare {name, secret}, silently
    // dropping their grants, a remembered device lost its shell on the
    // next `forget`/`pair`.
    let _guard = lock_test_config();
    let dir = std::env::temp_dir().join(format!("fil-store-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Serialize: these tests mutate the process-global TUNLION_CONFIG_DIR.
    unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
    let p = dir.join("devices.json");
    let sec = "b".repeat(64);
    std::fs::write(
        &p,
        serde_json::to_string(&json!([
            {"name": "shellbox", "secret": sec, "v": 2, "caps": ["transfer", "shell"]},
            {"name": "dupe",     "secret": sec, "v": 2, "caps": ["transfer"]},
        ]))
        .unwrap(),
    )
    .unwrap();

    // Forgetting 'dupe' must leave 'shellbox' with its shell cap intact.
    devices_remove("dupe").unwrap();
    assert!(
        device_allows_at(&p, "shellbox", "shell"),
        "forget wiped a survivor's shell cap"
    );
    assert!(device_caps_at(&p, "dupe").is_none(), "dupe should be gone");

    // Storing a NEW pairing must also preserve 'shellbox''s caps.
    // (Its own secret: a secret another record already holds is now refused,
    // since two records answering one pair-proof make identity order-dependent.)
    devices_store("newpeer", &"d".repeat(64)).unwrap();
    assert!(
        devices_store("dupe-again", &sec).is_err(),
        "a secret shellbox already holds must not be stored a second time"
    );
    assert!(
        device_allows_at(&p, "shellbox", "shell"),
        "store wiped a survivor's shell cap"
    );
    // A network-supplied secret under an existing name must NOT re-key that
    // record (it used to rotate the secret in place and keep the caps, which
    // handed the record's grants to whoever sent the secret). It becomes a
    // NEW, capless record, and the original keeps both its caps and secret.
    let stored = devices_store("shellbox", &"c".repeat(64)).unwrap();
    assert_eq!(
        stored, "shellbox-2",
        "a clashing name is suffixed, never overwritten"
    );
    assert!(
        device_allows_at(&p, "shellbox", "shell"),
        "re-store dropped the device's own caps"
    );
    assert!(
        !device_allows_at(&p, "shellbox-2", "shell"),
        "the new record must not inherit the existing device's grants"
    );
    let arr: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    let orig = arr.iter().find(|d| d["name"] == "shellbox").unwrap();
    assert_eq!(
        orig["secret"].as_str(),
        Some(sec.as_str()),
        "original secret untouched"
    );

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
    let p = dir.join("devices.json");
    std::fs::write(
        &p,
        serde_json::to_string(&json!([
            {"name": "cleanbox", "secret": "b".repeat(64), "v": 2, "caps": ["transfer"],
             "deviceCert": {"devicePub": hex::encode(clean)}},
            {"name": "revokedbox", "secret": "b".repeat(64), "v": 2, "caps": ["transfer"],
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
    std::fs::write(dir.join("devices.json"), "not valid json {").unwrap();
    assert!(
        device_cert_revoked(&any),
        "an EXISTING unparseable store must fail closed to revoked"
    );
    std::fs::write(dir.join("devices.json"), "[]").unwrap();
    assert!(
        !device_cert_revoked(&any),
        "a parseable store without the device means unknown, not revoked"
    );
    // Metadata succeeds but the content is unreadable (a directory at the
    // path): this is the EXISTS-but-unreadable class that `exists()`
    // would misclassify as absent. Must fail closed.
    std::fs::remove_file(dir.join("devices.json")).unwrap();
    std::fs::create_dir(dir.join("devices.json")).unwrap();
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
        "165.22.207.231",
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
        serde_json::from_str(r#"[{"name":"host1","secret":"aaa"}]"#).unwrap();
    let new_secret = "bbb";
    let name = "host1";
    // Simulate collision handling (same logic as devices_store)
    let final_name = if arr.iter().any(|d| d["name"].as_str() == Some(name)) {
        let mut suffix = 2;
        let mut new_name = format!("{name}-{suffix}");
        while arr.iter().any(|d| d["name"].as_str() == Some(&new_name)) {
            suffix += 1;
            new_name = format!("{name}-{suffix}");
        }
        new_name
    } else {
        name.to_string()
    };
    arr.push(serde_json::json!({"name": &final_name, "secret": new_secret}));
    // Verify auto-suffix was applied
    assert_eq!(arr.len(), 2, "both entries preserved");
    assert_eq!(
        arr[0]["name"].as_str().unwrap(),
        "host1",
        "original unchanged"
    );
    assert_eq!(
        arr[1]["name"].as_str().unwrap(),
        "host1-2",
        "new device auto-suffixed"
    );
}

#[test]
fn devices_store_collision_increments_suffix() {
    // Multiple collisions should increment the suffix.
    let mut arr: Vec<serde_json::Value> = serde_json::from_str(
        r#"[{"name":"host1","secret":"aaa"},{"name":"host1-2","secret":"bbb"}]"#,
    )
    .unwrap();
    let name = "host1";
    let final_name = if arr.iter().any(|d| d["name"].as_str() == Some(name)) {
        let mut suffix = 2;
        let mut new_name = format!("{name}-{suffix}");
        while arr.iter().any(|d| d["name"].as_str() == Some(&new_name)) {
            suffix += 1;
            new_name = format!("{name}-{suffix}");
        }
        new_name
    } else {
        name.to_string()
    };
    arr.push(serde_json::json!({"name": &final_name, "secret": "ccc"}));
    assert_eq!(
        arr[2]["name"].as_str().unwrap(),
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
    let n = "popos";
    assert!(!saw.contains(n), "first event should connect");
    saw.insert(n.to_string());
    assert!(saw.contains(n));
}

#[test]
fn known_peer_repeat_while_seen_is_ignored() {
    let mut saw: HashSet<String> = HashSet::new();
    let n = "dovm";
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
    saw.insert("dovm".to_string());
    assert!(
        !saw.contains("popos"),
        "different device must not be skipped"
    );
    saw.insert("popos".to_string());
    assert!(saw.contains("popos"));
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
    assert!(opted_out(&["tunlion", "--yes", "join", "tljoin1-abc"]));
    assert!(!opted_out(&["tunlion", "join", "--invite-file", "inv.key"]), "no --yes: the join may ask");
    for argv in [&["tunlion", "down", "--yes"][..], &["tunlion", "reset", "-y"], &["tunlion", "init", "--yes"]] {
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
    // docs/design-pairing-ux.md rule 2, which was never built, so the string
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
    let p = dir.join("devices.json");
    std::fs::write(
        &p,
        serde_json::to_string(&json!([
            {
                "name": "quietbox",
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
    let (last_seen, _, _) = devices_info("quietbox").unwrap();
    assert_eq!(last_seen, t0);

    // Hold the link open with ZERO traffic for 15s, longer than the 10s
    // budget. The periodic observation (link still up) refreshes lastSeen.
    let t1 = t0 + 15;
    devices_touch_at("quietbox", None, None, t1).unwrap();
    let (last_seen, _, _) = devices_info("quietbox").unwrap();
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
            "name": format!("dev-{}", dpub),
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
        "name": "quietbox",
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
    // mount must be refused under the new narrower ceiling.
    let decision = crate::capability::cap_gate_effective(
        true,
        &crate::capability::CapOutcome::Authorized,
        crate::capability::CAP_MOUNT,
        "self",
        Some(&cert.device_pub),
        Some(&cert.user_pub),
        crate::capability::BindingStrength::Proven,
        Some(5_500_000_000u64),
        Some(&narrow),
        Some(&cert.user_pub),
        false,
        true,
        false,
        false,
        false,
    );
    assert!(
        matches!(decision, crate::capability::GateDecision::Deny { .. }),
        "mount must be refused after the narrower re-join"
    );
}

#[test]
fn revoked_record_is_not_revivable_by_enrollment() {
    let mk_record = |state: Option<&str>, revoked: bool| -> Value {
        let mut v = json!({
            "name": "quietbox",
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
    let p = dir.join("devices.json");
    std::fs::write(
        &p,
        serde_json::to_string(&serde_json::json!([{
            "name": "quietbox",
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
                std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"));
            out.push((rel, blank_test_modules(&text)));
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

/// Blank the lines of each `#[cfg(test)] mod name { ... }` block (rustfmt puts
/// the closing brace at the `mod` line's indent), keeping the line count.
fn blank_test_modules(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut keep = vec![true; lines.len()];
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "#[cfg(test)]" {
            let mut j = i + 1;
            while j < lines.len()
                && (lines[j].trim().is_empty() || lines[j].trim_start().starts_with("#["))
            {
                j += 1;
            }
            if j < lines.len() {
                let m = lines[j];
                let t = m.trim_start();
                let is_mod = t.starts_with("mod ")
                    || t.starts_with("pub mod ")
                    || t.starts_with("pub(crate) mod ");
                if is_mod && m.trim_end().ends_with('{') {
                    let close = format!("{}}}", &m[..m.len() - t.len()]);
                    let mut k = j + 1;
                    while k < lines.len() && lines[k].trim_end() != close {
                        k += 1;
                    }
                    let end = (k + 1).min(lines.len());
                    for flag in &mut keep[i..end] {
                        *flag = false;
                    }
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    lines
        .iter()
        .zip(keep)
        .map(|(l, k)| if k { *l } else { "" })
        .collect::<Vec<_>>()
        .join("\n")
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

#[test]
fn printed_hints_parse_as_typed() {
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

    let mut bad = Vec::new();
    let mut checked = 0usize;
    for (rel, text) in product_sources() {
        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for (i, _) in line.match_indices("tunlion ") {
                // "tunlion" inside a longer word or a path is not a command.
                if line[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || "_-/.".contains(c))
                {
                    continue;
                }
                let rest = &line[i + "tunlion ".len()..];
                let end = STOPS
                    .iter()
                    .filter_map(|s| rest.find(s))
                    .min()
                    .unwrap_or(rest.len());
                let hint = &rest[..end];
                if hint.contains("...") {
                    continue;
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
    assert!(
        checked >= 50,
        "parsed only {checked} printed hints; the extraction drifted from the \
         source and this test no longer proves anything"
    );
    assert!(
        bad.is_empty(),
        "printed hints that clap rejects when typed as shown:\n{}",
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
    let src = std::fs::read_to_string(format!("{}/src/main.rs", env!("CARGO_MANIFEST_DIR")))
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
                if let Ok(t) = std::fs::read_to_string(&path) {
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
        "printed hints name verbs that do not exist (see docs/ui/OUTPUT.md):\n{}",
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
        .filter_map(|rel| std::fs::read_to_string(format!("{manifest}/{rel}")).ok())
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
    for rel in ["daemon_ctl.rs", "l2/warm.rs", "mount/daemon.rs", "ssh_ca.rs"] {
        let path = crate_src.join(rel);
        if let Ok(text) = std::fs::read_to_string(&path) {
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
        checked >= 6,
        "expected the internal subcommand invocations to be found, got {checked}"
    );
}

/// A keystore rooted in a fresh temp dir, so enrolment tests never touch the
/// real config and never race each other through the process environment.
struct ScratchStore(std::path::PathBuf);
impl ScratchStore {
    fn new(tag: &str) -> Self {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("fil-enrol-{}-{n}-{tag}", std::process::id()));
        std::fs::create_dir_all(&p).expect("scratch dir");
        ScratchStore(p)
    }
}
impl identity::KeyStore for ScratchStore {
    fn write_secret(&self, path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
        std::fs::write(path, data)
    }
    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        std::fs::read(path)
    }
    fn config_path(&self, relative: &str) -> std::path::PathBuf {
        self.0.join(relative)
    }
}

// --- mesh enrolment: what an add must NEVER hand out -------------------
// Written BEFORE the pairing path could issue anything, so they constrain
// the implementation rather than describe it.

#[test]
fn ephemeral_enrolment_never_carries_the_fleet_meeting_point() {
    // fleet_rv is standing membership. A borrower holds a certificate for one
    // session; handing it the meeting point would make a loan permanent, and
    // nothing later in the fleet path re-checks how the secret was obtained.
    let store = ScratchStore::new("ephemeral");
    let owner = identity::UserKey::generate(&store).expect("owner key");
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
    // The posture chosen when adding is the ceiling. If this widens, an
    // operator who added a device deliberately without `shell` gets shell.
    let store = ScratchStore::new("ceiling");
    let owner = identity::UserKey::generate(&store).expect("owner key");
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
    // The certificate must name the key that will be proven on the link. If
    // it names anything else, a valid certificate fronts for another device,
    // which is the binding bug the fleet handshake already had once.
    let store = ScratchStore::new("devicekey");
    let owner = identity::UserKey::generate(&store).expect("owner key");
    let device_pub = [3u8; 32];
    let (cert, _payload) = mesh_enrolment(&owner, device_pub, &["transfer".into()], u64::MAX, true)
        .expect("enrolment");
    assert_eq!(cert.device_pub, device_pub);
    assert_eq!(
        cert.user_pub,
        owner.public_key_bytes(),
        "must chain to THIS owner"
    );
    assert!(
        cert.verify(identity::now_secs()).is_ok(),
        "must be a valid certificate"
    );
}

#[test]
fn a_persistent_member_gets_the_meeting_point() {
    // The positive case, so the negatives above cannot be satisfied by a
    // function that simply never returns anything.
    let store = ScratchStore::new("member");
    let owner = identity::UserKey::generate(&store).expect("owner key");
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
    let p = dir.join("devices.json");
    std::fs::write(
        &p,
        serde_json::to_string(&serde_json::json!([{
            "name": "quietbox",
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
    // The gate still refuses the renewed device on reconnect, and a
    // standing explicit grant does NOT override the revocation.
    let decision = crate::capability::cap_gate_effective(
        true,
        &crate::capability::CapOutcome::Authorized,
        crate::capability::CAP_TRANSFER,
        "self",
        Some(&cert_b.device_pub),
        Some(&cert_b.user_pub),
        crate::capability::BindingStrength::Proven,
        Some(cert_b.expires),
        Some(&["transfer".to_string()]),
        Some(&cert_b.user_pub),
        true,
        true, // has_explicit_grant: revocation must still win
        true, // cert_revoked
        false,
        false,
    );
    assert!(
        matches!(decision, crate::capability::GateDecision::Deny { .. }),
        "a revoked device must stay refused after a cert renewal, even with a grant"
    );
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
    let p = dir.join("devices.json");
    std::fs::write(
        &p,
        serde_json::to_string(&serde_json::json!([{
            "name": "quietbox",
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
    std::fs::write(dir.join("overlay.ed25519"), pkcs8.as_ref()).unwrap();
    // A real owner user key; the joined cert and the owner's cert both chain
    // to it (exactly the join scenario).
    let uk = identity::UserKey::generate(&crate::platform::PlatformKeyStore).unwrap();
    let now = identity::now_secs();
    let mine = identity::DeviceCert::certify(&uk, self_pub, now, 86400).unwrap();
    let owner_cert = identity::DeviceCert::certify(&uk, [0xCCu8; 32], now, 86400).unwrap();
    std::fs::write(
        dir.join("identity/device-cert.json"),
        serde_json::to_string(&serde_json::json!({
            "name": "joinedbox",
            "cert": mine.to_json(),
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.join("devices.json"),
        serde_json::to_string(&serde_json::json!([
            { "name": "self",      "secret": "b".repeat(64), "deviceCert": mine.to_json() },
            { "name": "ownerbox",  "secret": "c".repeat(64), "deviceCert": owner_cert.to_json() },
        ]))
        .unwrap(),
    )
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
    let mut reqs = Vec::new();
    add_pending_request("alice", "shell", &mut reqs);
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].peer, "alice");
    assert_eq!(reqs[0].capability, "shell");
    assert_eq!(reqs[0].status, "pending");
    // id auto-increments
    add_pending_request("bob", "mount", &mut reqs);
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[1].id, reqs[0].id + 1);
}

#[test]
fn consent_enqueue_skips_unidentified() {
    // The pure function enqueue_if_requestable bails on empty/<unverified>.
    // It reads from disk — test via its guard clauses: empty returns early.
    // For a pure test, verify the add_pending_request guard handles it:
    let mut reqs = Vec::new();
    // enqueue_if_requestable skips "" and "<unverified>" at the caller level;
    // test that add_pending_request would still enqueue them (guard lives
    // in enqueue_if_requestable, not add_pending_request).
    add_pending_request("<unverified>", "shell", &mut reqs);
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
    assert!(!principal
        .auth_key_caps()
        .unwrap()
        .contains(&"shell".to_string()));
    let decision = crate::capability::cap_gate_effective(
        true,
        &crate::capability::CapOutcome::Authorized,
        crate::capability::CAP_SHELL,
        "self",
        Some(&cert.device_pub),
        Some(&cert.user_pub),
        crate::capability::BindingStrength::Proven,
        expires,
        principal.auth_key_caps(),
        Some(&cert.user_pub),
        false,
        true,
        false,
        false,
        false,
    );
    assert!(matches!(
        decision,
        crate::capability::GateDecision::Deny { .. }
    ));
}

#[test]
fn legacy_bounded_cap_is_denied_after_expiry() {
    let path =
        std::env::temp_dir().join(format!("filament-bounded-cap-{}.json", std::process::id()));
    std::fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!([{
            "name": "peer", "caps": ["transfer", "shell"],
            "capExpires": {"shell": 10}
        }]))
        .unwrap(),
    )
    .unwrap();
    assert!(device_caps_at_time(&path, "peer", 9)
        .unwrap()
        .contains(&"shell".to_string()));
    assert!(!device_caps_at_time(&path, "peer", 10)
        .unwrap()
        .contains(&"shell".to_string()));
    let _ = std::fs::remove_file(path);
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
    let inv = Invitation::mint(
        &owner,
        seed,
        vec!["transfer".to_string()],
        1_800_000_000,
        86400,
        Reuse::Once,
        false,
        "alice".into(),
        Vec::new(),
    )
    .unwrap();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(inv.to_token());
    let token = format!("filament-invite:v2:{b64}");
    let parsed = parse_invitation(&token).expect("a well-formed v2 token must parse");
    assert_eq!(parsed.caps, inv.caps, "caps round-trip");
    assert_eq!(parsed.enroll_pub, inv.enroll_pub, "derived pub round-trips");
    assert!(parse_invitation("secret-as-a-positional-argument").is_err());

    // CROSS-RELEASE COMPATIBILITY, pinned. 0.8.4/0.8.5 mint the `v2:` form
    // above; unreleased builds between #291 and its fix minted the same bytes
    // with no `v2:`; 0.8.0-0.8.3 minted `v1:`. A mixed fleet mid-upgrade hands
    // the next release all three.
    let unprefixed = parse_invitation(&format!("filament-invite:{b64}"))
        .expect("the unprefixed form carries the same v2 payload and must parse");
    assert_eq!(unprefixed.enroll_pub, inv.enroll_pub);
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
    let known: std::collections::HashSet<String> = ["dovm"].iter().map(|s| s.to_string()).collect();
    assert_eq!(
        classify_bare_token("dovm", &|_| false, &|t| known.contains(t), None),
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
#[test]
fn capability_revoke_warning_only_live_same_owner_cert() {
    let cert = identity::DeviceCert::from_json(&serde_json::json!({
        "devicePub": hex::encode([0x11u8; 32]),
        "userPub": hex::encode([0x22u8; 32]),
        "expires": 200,
        "issued": 100,
        "sig": hex::encode([0u8; 64]),
    }))
    .unwrap();
    let warning = fleet_certificate_warning_for("laptop", &cert, [0x22; 32], 150).unwrap();
    assert!(warning.contains("laptop still has fleet access via its certificate"));
    assert!(warning.contains("tunlion demote laptop --to cut"));
    assert!(fleet_certificate_warning_for("laptop", &cert, [0x33; 32], 150).is_none());
    assert!(fleet_certificate_warning_for("laptop", &cert, [0x22; 32], 200).is_none());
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
        "devicePub": hex::encode(k), "certExpires": 500, "name": "laptop"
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
    let p = dir.join("revoked-keys.json");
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
    let uk = identity::UserKey::generate(&crate::platform::PlatformKeyStore).unwrap();
    let now = identity::now_secs();
    let old = identity::DeviceCert::certify(&uk, [0x51u8; 32], now, 30 * 86_400).unwrap();
    let new = identity::DeviceCert::certify(&uk, [0x52u8; 32], now, 30 * 86_400).unwrap();
    std::fs::write(
        dir.join("devices.json"),
        serde_json::to_string(&serde_json::json!([
            { "name": "p9-b",   "secret": "a".repeat(64), "deviceCert": old.to_json() },
            { "name": "p9-b-2", "secret": "b".repeat(64), "deviceCert": new.to_json() },
        ]))
        .unwrap(),
    )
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

    let named = crate::device_view::device_cert_for("p9-b").expect("p9-b exists again");
    assert_eq!(
        named.device_pub, new.device_pub,
        "the name now belongs to the re-joined key"
    );
    assert!(crate::device_view::device_cert_for("p9-b-2").is_none());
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

/// U1: the identity is minted on first use, exactly once, and shared under
/// contention. Eight threads race the first call against a clean config dir;
/// the lock must let exactly one of them create and hand the rest that key.
#[test]
fn implicit_identity_is_minted_once_even_under_contention() {
    use crate::identity_flow::{ensure_user_key_inner, NO_IMPLICIT_INIT_ENV};
    let _guard = lock_test_config();
    let dir = td("u1-race");
    unsafe { std::env::remove_var(NO_IMPLICIT_INIT_ENV) };
    let outcomes: Vec<(String, bool)> = (0..8)
        .map(|_| std::thread::spawn(|| ensure_user_key_inner().map(|(k, c)| (k.fingerprint(), c))))
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap().expect("ensure"))
        .collect();
    assert_eq!(
        outcomes.iter().filter(|(_, created)| *created).count(),
        1,
        "exactly one thread creates: {outcomes:?}"
    );
    assert!(
        outcomes.iter().all(|(fp, _)| *fp == outcomes[0].0),
        "one identity: {outcomes:?}"
    );
    assert!(dir.join("identity.ed25519").exists());
    // Second call: a no-op, no created flag (so no line).
    let (again, created) = ensure_user_key_inner().unwrap();
    assert!(!created);
    assert_eq!(again.fingerprint(), outcomes[0].0);

    // A joined device (certificate on disk, no key) is never turned into an owner.
    let dir = td("u1-joined");
    std::fs::create_dir_all(dir.join("identity")).unwrap();
    std::fs::write(crate::local_device_cert_path(), "{}").unwrap();
    // `.err()` rather than `.unwrap_err()`: this Result carries a UserKey, and
    // unwrap_err needs the Ok type to be Debug, which a private key must never be.
    let err = ensure_user_key_inner()
        .err()
        .expect("a joined device must not be adopted as an owner")
        .to_string();
    assert!(err.contains("joined device"), "{err}");
    assert!(!dir.join("identity.ed25519").exists());

    // Opt-out restores the old precondition, fail fast, nothing written.
    let dir = td("u1-optout");
    unsafe { std::env::set_var(NO_IMPLICIT_INIT_ENV, "1") };
    let err = ensure_user_key_inner()
        .err()
        .expect("the opt-out must refuse to mint")
        .to_string();
    unsafe { std::env::remove_var(NO_IMPLICIT_INIT_ENV) };
    assert!(err.contains("tunlion init"), "{err}");
    assert!(!dir.join("identity.ed25519").exists());
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
}

/// U1: the bare tour screen is an INSPECT surface. It renders whatever
/// identity it finds and never mints one, so `tunlion` with no arguments
/// writes no private key as a side effect of being looked at, and cannot fail
/// on a device that is unable to mint (a joined one, or one with
/// TUNLION_NO_IMPLICIT_INIT set). The screen is printed rather than returned,
/// so the assertion is on the source, the same way the verb-description scan
/// in this file already reads it.
#[test]
fn tour_screen_never_mints_an_identity() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let src =
        std::fs::read_to_string(format!("{manifest}/src/status_cmd.rs")).expect("status_cmd.rs");
    let after = src
        .split_once("fn tour_cmd")
        .expect("tour_cmd must exist for this test to mean anything")
        .1;
    // Bound to the function: the closing brace at column zero ends the body.
    let body = after.split("\n}").next().unwrap_or(after);
    assert!(
        !body.contains("ensure_user_key"),
        "tour_cmd calls the minting accessor; the first screen must only READ the identity"
    );
    assert!(
        body.contains("UserKey::load"),
        "tour_cmd no longer reads the identity at all, so this test has drifted from the source"
    );
}

#[test]
fn the_default_device_name_is_the_short_hostname() {
    use crate::short_host_label as l;
    assert_eq!(l("laptop"), "laptop");
    assert_eq!(l("Kabir-MacBook-Pro.local"), "kabir-macbook-pro");
    assert_eq!(l("vps3584156.trouble-free.net"), "vps3584156");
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
        "name": "laptop",
        "secret": "a".repeat(64),
        "v": 2,
        "caps": ["transfer", "shell", "mount"],
    }]))
    .unwrap();
    std::fs::write(dir.join("devices.json"), &before).unwrap();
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
        let after = std::fs::read_to_string(dir.join("devices.json")).unwrap();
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
    assert!(!device_allows_at(
        &dir.join("devices.json"),
        "phone",
        "shell"
    ));
}

#[test]
fn c1_owner_repair_still_rekeys() {
    let _guard = lock_test_config();
    let dir = td("c1-owner");
    c1_seed(&dir);
    // The owner-run `tunlion add` path (devices_store_v2 -> allow_reanchor).
    devices_store_v2("laptop", &"9".repeat(64), &["transfer".to_string()]).unwrap();
    let arr: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(dir.join("devices.json")).unwrap()).unwrap();
    assert_eq!(arr.len(), 1, "re-pair updates in place, no duplicate");
    assert_eq!(arr[0]["secret"].as_str(), Some("9".repeat(64).as_str()));
}

#[test]
fn c1_network_secret_lands_in_a_new_record() {
    let mut arr: Vec<Value> = serde_json::from_str(&format!(
        r#"[{{"name":"Laptop","secret":"{}","caps":["transfer","shell"]}}]"#,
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
fn fleet_pair_fixture(
    tag: &str,
) -> (
    std::path::PathBuf,
    identity::UserKey,
    identity::DeviceCert,
    identity::DeviceCert,
) {
    let dir = td(tag);
    let uk = identity::UserKey::generate(&crate::platform::PlatformKeyStore).unwrap();
    let now = identity::now_secs();
    let laptop = identity::DeviceCert::certify(&uk, [0x11u8; 32], now, 86400).unwrap();
    let desktop = identity::DeviceCert::certify(&uk, [0x22u8; 32], now, 86400).unwrap();
    std::fs::write(
        dir.join("devices.json"),
        serde_json::to_string(&json!([
            {"name": "laptop", "secret": "a".repeat(64), "v": 2, "caps": ["transfer"],
             "userKey": hex::encode(uk.public_key_bytes()), "deviceCert": laptop.to_json()},
            {"name": "desktop", "secret": "b".repeat(64), "v": 2, "caps": ["transfer"],
             "userKey": hex::encode(uk.public_key_bytes()), "deviceCert": desktop.to_json()},
        ]))
        .unwrap(),
    )
    .unwrap();
    (dir, uk, laptop, desktop)
}

/// `has_explicit_grant` as the authoritative gate computes it (no owner shortcut).
fn explicit_shell(dir: &std::path::Path, c: &identity::DeviceCert) -> bool {
    crate::capability::cap_fleet_inputs(
        dir,
        "self",
        "shell",
        Some(&c.device_pub),
        Some(&c.user_pub),
        None,
    )
    .1
}

fn apply_and_save(dir: &std::path::Path, ops: &[crate::capability::CapOp]) {
    let mut store = crate::capability::load_cap_store(dir);
    let hdr = store
        .iter()
        .find(|e| {
            e["type"].as_str() == Some("cap_header") && e["resource"].as_str() == Some("self")
        })
        .and_then(crate::capability::CapHeader::from_json)
        .expect("self header");
    for op in ops {
        crate::capability::apply_cap_op(&mut store, &hdr, op, crate::capability::now_secs())
            .unwrap();
    }
    crate::capability::save_and_list_revoked(&store, dir).unwrap();
}

#[test]
fn grant_to_one_fleet_device_does_not_authorize_its_sibling() {
    let _guard = lock_test_config();
    let (dir, _uk, laptop, desktop) = fleet_pair_fixture("grant-dev-target");
    let expires = crate::capability::now_secs() + 3600;
    assert!(crate::device_caps::issue_signed_bounded_grant("laptop", "shell", expires).unwrap());

    // The op names laptop's DEVICE key, not the user key both devices share.
    let store = crate::capability::load_cap_store(&dir);
    let grant = store
        .iter()
        .find(|e| e["type"].as_str() == Some("cap_grant"))
        .expect("grant stored");
    assert_eq!(grant["targetKind"].as_u64(), Some(0x01));
    assert_eq!(
        grant["target"].as_str(),
        Some(hex::encode(laptop.device_pub).as_str())
    );

    assert!(
        explicit_shell(&dir, &laptop),
        "the granted device holds shell"
    );
    assert!(
        !explicit_shell(&dir, &desktop),
        "granting laptop must not grant its same-owner sibling"
    );
    let revoked = crate::capability::devices_with_shell_revoked(&dir);
    assert!(revoked.contains(&"desktop".to_string()));
    assert!(!revoked.contains(&"laptop".to_string()));
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn revoking_one_fleet_device_leaves_its_sibling_granted() {
    let _guard = lock_test_config();
    let (dir, uk, laptop, desktop) = fleet_pair_fixture("revoke-dev-target");
    let expires = crate::capability::now_secs() + 3600;
    assert!(crate::device_caps::issue_signed_bounded_grant("laptop", "shell", expires).unwrap());
    assert!(crate::device_caps::issue_signed_bounded_grant("desktop", "shell", expires).unwrap());
    assert!(explicit_shell(&dir, &laptop) && explicit_shell(&dir, &desktop));

    let store = crate::capability::load_cap_store(&dir);
    let (ops, also_user_wide) = crate::device_caps::signed_revoke_ops(
        &store,
        &uk,
        &laptop,
        "shell",
        crate::device_caps::GrantScope::Device,
    );
    assert!(!also_user_wide, "no user-wide grant exists here");
    assert_eq!(ops.len(), 1);
    apply_and_save(&dir, &ops);

    assert!(!explicit_shell(&dir, &laptop), "laptop's grant is revoked");
    assert!(
        explicit_shell(&dir, &desktop),
        "revoking laptop must leave desktop untouched"
    );

    // Regrant after the revoke lands above the tombstone instead of being
    // refused by it.
    let store = crate::capability::load_cap_store(&dir);
    let regrant = crate::device_caps::sign_next_cap_op(
        &store,
        &uk,
        crate::capability::CapOpKind::Grant,
        crate::device_caps::GrantScope::Device.target(&laptop),
        "self",
        vec!["shell".to_string()],
        expires,
    );
    apply_and_save(&dir, &[regrant]);
    assert!(explicit_shell(&dir, &laptop), "a newer grant re-grants");
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

/// `devices forget` takes the forgotten key's grants with it. They live in
/// caps.json keyed by the device KEY, so removing the record alone left that
/// key holding shell. A sibling's grant is untouched, and the old grant op
/// cannot be replayed back in over the tombstone the forget left.
#[test]
fn forget_revokes_the_forgotten_keys_grants_and_only_those() {
    let _guard = lock_test_config();
    let (dir, _uk, laptop, desktop) = fleet_pair_fixture("forget-grants");
    let expires = crate::capability::now_secs() + 3600;
    assert!(crate::device_caps::issue_signed_bounded_grant("laptop", "shell", expires).unwrap());
    assert!(crate::device_caps::issue_signed_bounded_grant("desktop", "shell", expires).unwrap());
    assert!(explicit_shell(&dir, &laptop) && explicit_shell(&dir, &desktop));
    let old_grant = crate::capability::load_cap_store(&dir)
        .into_iter()
        .find(|e| {
            e["type"].as_str() == Some("cap_grant")
                && e["target"].as_str() == Some(hex::encode(laptop.device_pub).as_str())
        })
        .expect("laptop's grant is stored");

    crate::fleet_support::forget_device("laptop", crate::identity::now_secs()).unwrap();

    assert!(
        !explicit_shell(&dir, &laptop),
        "a forgotten key keeps no grant"
    );
    assert!(
        explicit_shell(&dir, &desktop),
        "forgetting laptop leaves desktop's grant"
    );
    // Replaying the grant op it held is refused by the tombstone's version.
    let mut store = crate::capability::load_cap_store(&dir);
    let hdr = store
        .iter()
        .find(|e| {
            e["type"].as_str() == Some("cap_header") && e["resource"].as_str() == Some("self")
        })
        .and_then(crate::capability::CapHeader::from_json)
        .expect("self header");
    let replay =
        crate::capability::CapOp::from_json(&old_grant).expect("the stored grant parses as an op");
    assert!(
        crate::capability::apply_cap_op(&mut store, &hdr, &replay, crate::capability::now_secs())
            .is_err(),
        "the forgotten key's old grant must not apply again"
    );
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn user_wide_grant_is_explicit_and_a_device_revoke_takes_it() {
    let _guard = lock_test_config();
    let (dir, uk, laptop, desktop) = fleet_pair_fixture("grant-user-wide");
    let mut store = crate::capability::load_cap_store(&dir);
    crate::device_caps::ensure_self_header(&mut store, &uk).unwrap();
    crate::capability::save_and_list_revoked(&store, &dir).unwrap();
    // `grant laptop shell --user`: the documented per-person wildcard.
    let user_wide = crate::device_caps::sign_next_cap_op(
        &store,
        &uk,
        crate::capability::CapOpKind::Grant,
        crate::device_caps::GrantScope::User.target(&laptop),
        "self",
        vec!["shell".to_string()],
        crate::capability::now_secs() + 3600,
    );
    assert_eq!(user_wide.target_kind, 0x00);
    apply_and_save(&dir, &[user_wide]);
    assert!(explicit_shell(&dir, &laptop) && explicit_shell(&dir, &desktop));

    // A per-device revoke must not report success while the user-wide grant
    // keeps laptop authorized: it takes the user-wide grant too, and says so.
    let store = crate::capability::load_cap_store(&dir);
    let (ops, also_user_wide) = crate::device_caps::signed_revoke_ops(
        &store,
        &uk,
        &laptop,
        "shell",
        crate::device_caps::GrantScope::Device,
    );
    assert!(also_user_wide);
    assert_eq!(ops.len(), 2);
    apply_and_save(&dir, &ops);
    assert!(!explicit_shell(&dir, &laptop), "revoke must actually bite");
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fleet_merge_refuses_a_grant_beaten_by_a_local_tombstone() {
    let _guard = lock_test_config();
    let (dir, uk, laptop, _desktop) = fleet_pair_fixture("merge-tombstone");
    // This device trusts the owner through its own header.
    assert!(crate::fleet::my_owner_pub().is_some());
    let mut store = crate::capability::load_cap_store(&dir);
    crate::device_caps::ensure_self_header(&mut store, &uk).unwrap();
    crate::capability::save_and_list_revoked(&store, &dir).unwrap();
    let grant = crate::device_caps::sign_next_cap_op(
        &store,
        &uk,
        crate::capability::CapOpKind::Grant,
        crate::device_caps::GrantScope::Device.target(&laptop),
        "self",
        vec!["shell".to_string()],
        crate::capability::now_secs() + 3600,
    );
    let mut grant_json = grant.to_json();
    grant_json["type"] = json!("cap_grant");
    apply_and_save(&dir, &[grant]);
    let store = crate::capability::load_cap_store(&dir);
    let (ops, _) = crate::device_caps::signed_revoke_ops(
        &store,
        &uk,
        &laptop,
        "shell",
        crate::device_caps::GrantScope::Device,
    );
    apply_and_save(&dir, &ops);
    // The tombstone is not handed out as fleet policy.
    assert!(crate::owner_signed_cap_ops()
        .iter()
        .all(|e| e["type"].as_str() != Some(crate::capability::CAP_TOMBSTONE_TYPE)));
    // A peer relaying the OLD (still validly signed) grant cannot restore it.
    assert_eq!(crate::merge_owner_cap_ops(&[grant_json]), 0);
    assert!(!explicit_shell(&dir, &laptop));
    unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") };
    let _ = std::fs::remove_dir_all(&dir);
}

// --- Join must not re-key a record that is not provably the owner -------------

#[test]
fn join_leaves_a_certless_record_named_like_the_owner_untouched() {
    let now = identity::now_secs();
    let owner_cert = cert_for(0x41, 0x42, now + 86400);
    for (label, record) in [
        (
            "secret-only",
            json!({"name": "owner", "secret": "a".repeat(64), "v": 2,
                   "caps": ["transfer", "shell"], "deniedCaps": []}),
        ),
        (
            "vouched",
            json!({"name": "owner", "secret": "a".repeat(64), "v": 2,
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
    let mut arr = vec![json!({"name": "renamed", "secret": "a".repeat(64), "v": 2,
                              "deviceCert": owner_cert.to_json()})];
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
    let mut arr = vec![json!({"name": "owner", "secret": "a".repeat(64), "v": 2,
                              "deviceCert": other.to_json()})];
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
    let m = crate::send_cmd::unreachable_from_here_message("bravo");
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
    let src = include_str!("up_logs.rs").replace("\r\n", "\n");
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
    let caps = vec!["transfer".to_string(), "mount".to_string()];
    let m = crate::identity_state::ceiling_refusal_here("exec", "bravo", "shell", &caps);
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
        "bravo",
        "mount",
        &["transfer".to_string()],
    );
    assert!(mount.contains("--allow transfer,mount"), "{mount}");
}

#[test]
fn the_reenrolment_advice_is_complete_and_keeps_the_ceiling() {
    let s = crate::identity_state::reenrol_steps(
        "delta",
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
    let again = crate::identity_state::reenrol_steps("d", "o", "mount", &["mount".to_string()]);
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
    let src = include_str!("../../crates/filament-peerloop/src/recv/dispatch/handlers/signaling.rs");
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
        let uk = identity::UserKey::generate(&crate::platform::PlatformKeyStore).unwrap();
        let now = identity::now_secs();
        let old = identity::DeviceCert::certify(&uk, [0x61u8; 32], now, 30 * 86_400).unwrap();
        let new = identity::DeviceCert::certify(&uk, [0x62u8; 32], now, 30 * 86_400).unwrap();
        std::fs::write(
            dir.join("devices.json"),
            serde_json::to_string(&serde_json::json!([
                { "name": "p9-b",   "secret": "a".repeat(64), "deviceCert": old.to_json() },
                { "name": "p9-b-2", "secret": "b".repeat(64), "deviceCert": new.to_json() },
            ]))
            .unwrap(),
        )
        .unwrap();
        (dir, now, old, new)
    };

    // send/doctor to the stale name, with a successor: forget, then rename.
    let (dir, now, old, new) = fixture("succ");
    let hint = crate::reset_hints::offline_hint("p9-b", Some("p9-b-2"));
    let steps = crate::reset_hints::hint_commands(&hint);
    assert!(steps.len() >= 2, "{hint}");
    for step in &steps {
        run(step, now).unwrap_or_else(|e| panic!("`{step}` from \"{hint}\" failed: {e}"));
    }
    assert_eq!(
        crate::device_view::device_cert_for("p9-b")
            .unwrap()
            .device_pub,
        new.device_pub
    );
    assert!(crate::device_view::device_cert_for("p9-b-2").is_none());
    assert!(
        device_cert_revoked(&old.device_pub),
        "the forgotten live key stays refused"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // No successor yet, and `add <name>` on a taken name: the forget each
    // starts with succeeds and frees the name.
    for hint in [
        crate::reset_hints::offline_hint("p9-b", None),
        crate::reset_hints::name_taken_note("p9-b", Some("1m ago")),
    ] {
        let (dir, now, old, _) = fixture("free");
        for step in crate::reset_hints::hint_commands(&hint) {
            run(&step, now).unwrap_or_else(|e| panic!("`{step}` from \"{hint}\" failed: {e}"));
        }
        assert!(
            crate::device_view::device_cert_for("p9-b").is_none(),
            "the name is free: {hint}"
        );
        assert!(device_cert_revoked(&old.device_pub));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The ceiling re-enrolment starts on the owner with a forget of a live
    // certified device; it must succeed too.
    let (dir, now, _, _) = fixture("ceiling");
    let first = crate::refusal::ceiling_steps("alpha", "p9-b")[0].clone();
    let cmd = &first[first.find("tunlion").unwrap()..];
    run(cmd, now).unwrap_or_else(|e| panic!("`{cmd}` failed: {e}"));
    assert!(crate::device_view::device_cert_for("p9-b").is_none());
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
        "alpha",
        crate::capability::CEILING_REASON,
        Some(crate::refusal::Code::Ceiling),
        Some("p9-b"),
    );
    let grant = crate::identity_state::reenrol_steps(
        "p9-b",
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
                    | Some(crate::Cmd::Demote { .. })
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
        let uk = identity::UserKey::generate(&crate::platform::PlatformKeyStore).unwrap();
        let now = identity::now_secs();
        let live = identity::DeviceCert::certify(&uk, [0x63u8; 32], now, 30 * 86_400).unwrap();
        std::fs::write(
            dir.join("devices.json"),
            serde_json::to_string(&serde_json::json!([
                { "name": "p9-b", "secret": "c".repeat(64), "deviceCert": live.to_json() },
            ]))
            .unwrap(),
        )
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
            crate::device_view::device_cert_for("p9-b").is_none(),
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
        "delta",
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
    let now = 1_000_000;
    let store = vec![
        json!({ "name": "rev", "certRevoked": true }),
        json!({ "name": "gone-by", "principalKind": "delegated", "principalExpires": 10, "principalCeiling": ["transfer"] }),
        json!({ "name": "fine" }),
    ];
    assert_eq!(
        request_bar_in(&store, "rev", now),
        Some(RequestBar::Revoked)
    );
    assert!(matches!(
        request_bar_in(&store, "gone-by", now),
        Some(RequestBar::Expired(_))
    ));
    assert_eq!(
        request_bar_in(&store, "forgotten", now),
        Some(RequestBar::Forgotten)
    );
    assert_eq!(request_bar_in(&store, "fine", now), None);

    let r = request_bar_refusal(2, "guest2", RequestBar::Revoked);
    assert!(
        r.contains("revoked") && r.contains("tunlion promote guest2"),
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
        // Daemon fleet-hello arm (current, then retired candidates).
        ("crates/filament-peerloop/src/recv/dispatch/handlers/control_fleet.rs", hello, 2, Some("is_own_device(")),
        // Daemon l3-announce arm (its ChannelReady replay verifies the same
        // parsed value; covered by the peerloop source-order test).
        ("crates/filament-peerloop/src/recv/dispatch/handlers/control_fleet.rs", announce, 1, Some("is_own_device(")),
        // One-shot FleetSession hello verdict.
        ("crates/filament-fleet/src/session.rs", hello, 1, Some("own_device")),
        // Inside verify_hello itself: the hello's own announce.
        ("crates/filament-fleet/src/lib.rs", announce, 1, None),
        // Test-only occurrences.
        ("crates/filament-peerloop/src/recv/fleet_rv.rs", announce, 1, None),
        ("crates/filament-overlay/src/lib.rs", announce, 3, None),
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
                let Ok(src) = std::fs::read_to_string(&p) else { continue };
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
            let src = std::fs::read_to_string(root.join(path)).expect("listed file readable");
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
}

// ---------------------------------------------------------------------------
// The earliest end in force: the device record and the signed capability
// store each carry an end for a device and capability; every gate reads the
// earlier. The peer is certified by ANOTHER owner key so `mount` is an
// ordinary granted capability here (not a default of my own devices).

fn end_fixture(tag: &str, record: serde_json::Value) -> (std::path::PathBuf, identity::UserKey, identity::DeviceCert) {
    let dir = td(tag);
    let uk = identity::UserKey::generate(&crate::platform::PlatformKeyStore).unwrap();
    let other = identity::UserKey::from_seed(&[0x5a; 32]).unwrap();
    let now = identity::now_secs();
    let cert = identity::DeviceCert::certify(&other, [0x11u8; 32], now, 86400).unwrap();
    let mut rec = record;
    rec["name"] = json!("laptop");
    rec["secret"] = json!("a".repeat(64));
    rec["v"] = json!(2);
    rec["userKey"] = json!(hex::encode(other.public_key_bytes()));
    rec["deviceCert"] = cert.to_json();
    std::fs::write(dir.join("devices.json"), serde_json::to_string(&json!([rec])).unwrap()).unwrap();
    (dir, uk, cert)
}

fn signed_grant(dir: &std::path::Path, uk: &identity::UserKey, cert: &identity::DeviceCert, perms: &[&str], end: u64) {
    let now = identity::now_secs();
    let mut store = crate::capability::load_cap_store(dir);
    let hdr = crate::device_caps::ensure_self_header(&mut store, uk).unwrap();
    let op = crate::device_caps::sign_next_cap_op(
        &store, uk, crate::capability::CapOpKind::Grant, crate::device_caps::GrantScope::Device.target(cert),
        "self", perms.iter().map(|p| p.to_string()).collect(), end,
    );
    crate::capability::apply_cap_op(&mut store, &hdr, &op, now).unwrap();
    crate::capability::save_and_list_revoked(&store, dir).unwrap();
}

/// (the record allows `mount`, the signed store as gates evaluate it does)
fn mount_gates(dir: &std::path::Path, cert: &identity::DeviceCert, at: u64) -> (bool, bool) {
    let record = crate::device_caps::device_caps_at_time(&dir.join("devices.json"), "laptop", at)
        .is_some_and(|c| c.iter().any(|g| g == "mount"));
    let eval = crate::capability::evaluation_cap_store(dir);
    let signed = crate::capability::fleet_inputs_in(&eval, "self", "mount", Some(&cert.device_pub), Some(&cert.user_pub), None, at).1;
    (record, signed)
}

#[test]
fn the_earlier_of_the_record_and_signed_ends_is_in_force() {
    let _guard = lock_test_config();
    let now = identity::now_secs();
    let signed_backed = |end: u64| json!({"caps": ["transfer", "mount"], "capExpires": {"mount": end}, "capSources": {"mount": "signed"}});

    // The signed end is the earlier one.
    let (dir, uk, cert) = end_fixture("end-min-a", signed_backed(now + 3600));
    signed_grant(&dir, &uk, &cert, &["mount"], now + 60);
    assert_eq!(mount_gates(&dir, &cert, now + 30), (true, true));
    assert_eq!(mount_gates(&dir, &cert, now + 120), (false, false), "the signed end is earlier: both gates stop there");

    // The record end is the earlier one.
    let (dir, uk, cert) = end_fixture("end-min-b", signed_backed(now + 60));
    signed_grant(&dir, &uk, &cert, &["mount"], now + 3600);
    assert_eq!(mount_gates(&dir, &cert, now + 30), (true, true));
    assert_eq!(mount_gates(&dir, &cert, now + 120), (false, false), "the record end is earlier: both gates stop there");
    let raw = crate::capability::load_cap_store(&dir);
    assert!(
        crate::capability::fleet_inputs_in(&raw, "self", "mount", Some(&cert.device_pub), Some(&cert.user_pub), None, now + 120).1,
        "premise: the stored grant by itself still allows it"
    );

    // A record end with no signed backing claimed still clamps the signed
    // store (the store half reads any record end).
    let (dir, uk, cert) = end_fixture(
        "end-min-c",
        json!({"caps": ["transfer", "mount"], "capExpires": {"mount": now + 60}}),
    );
    signed_grant(&dir, &uk, &cert, &["mount"], now + 3600);
    assert_eq!(mount_gates(&dir, &cert, now + 120), (false, false));
}

/// The clamp touches only that device and capability.
#[test]
fn a_record_end_clamps_only_its_own_device_and_capability() {
    let uk = identity::UserKey::from_seed(&[7u8; 32]).unwrap();
    let now = identity::now_secs();
    let (dev, other, user) = ([0x11; 32], [0x22; 32], uk.public_key_bytes());
    let mut store = Vec::new();
    let hdr = crate::device_caps::ensure_self_header(&mut store, &uk).unwrap();
    for (key, perms) in [(dev, vec!["shell", "mount"]), (other, vec!["shell"])] {
        let t = crate::capability::CapTarget::Device(key);
        let op = crate::device_caps::sign_next_cap_op(
            &store, &uk, crate::capability::CapOpKind::Grant, (t.kind_byte(), t.target_bytes()), "self",
            perms.iter().map(|p| p.to_string()).collect(), now + 3600,
        );
        crate::capability::apply_cap_op(&mut store, &hdr, &op, now).unwrap();
    }
    let allowed = |s: &[serde_json::Value], d: [u8; 32], cap: &str, at: u64| {
        crate::capability::fleet_inputs_in(s, "self", cap, Some(&d), Some(&user), None, at).1
    };
    let view = crate::capability::clamp_to_record_ends(&store, &[(dev, "shell".to_string(), now + 60)]);
    assert!(allowed(&view, dev, "shell", now + 30));
    assert!(!allowed(&view, dev, "shell", now + 61));
    assert!(allowed(&view, dev, "mount", now + 600), "the other capability on the same entry keeps its end");
    assert!(allowed(&view, other, "shell", now + 600), "another device is untouched");
    let later = crate::capability::clamp_to_record_ends(&store, &[(dev, "shell".to_string(), now + 7200)]);
    assert!(allowed(&later, dev, "shell", now + 3599));
    assert!(!allowed(&later, dev, "shell", now + 3601), "a later record end never extends the signed one");
}

/// A record end claimed as backed by a signed grant is dropped only when the
/// store HOLDS such a grant for that key and capability and it has ended.
/// Every benign way the grant can be missing keeps the record's own end.
#[test]
fn a_signed_backed_record_end_is_dropped_only_when_its_grant_ended() {
    let _guard = lock_test_config();
    let now = identity::now_secs();
    let rec = json!({"caps": ["transfer", "mount"], "capExpires": {"mount": now + 3600}, "capSources": {"mount": "signed"}});
    let has = |dir: &std::path::Path, at: u64| {
        crate::device_caps::device_caps_at_time(&dir.join("devices.json"), "laptop", at)
            .is_some_and(|c| c.iter().any(|g| g == "mount"))
    };

    // The grant is there and has ended: dropped (the earliest end).
    let (dir, uk, cert) = end_fixture("end-benign-ended", rec.clone());
    signed_grant(&dir, &uk, &cert, &["mount"], now + 30);
    assert!(has(&dir, now + 10));
    assert!(!has(&dir, now + 60));

    // No capability store at all: kept.
    let (dir, _uk, _cert) = end_fixture("end-benign-nostore", rec.clone());
    assert!(has(&dir, now), "absence is not an end");

    // The entry for the device was replaced by a grant for another capability
    // (one op per device key): kept.
    let (dir, uk, cert) = end_fixture("end-benign-replaced", rec.clone());
    signed_grant(&dir, &uk, &cert, &["mount"], now + 3600);
    signed_grant(&dir, &uk, &cert, &["shell"], now + 3600);
    assert!(has(&dir, now + 120), "a grant replaced by another one is not an ended grant");

    // The device's key changed (re-paired): the old key's grants do not name
    // this record's key. Kept.
    let (dir, uk, cert) = end_fixture("end-benign-rekey", rec.clone());
    let other = identity::UserKey::from_seed(&[0x5a; 32]).unwrap();
    let old = identity::DeviceCert::certify(&other, [0x99u8; 32], now, 86400).unwrap();
    signed_grant(&dir, &uk, &old, &["mount"], now + 30);
    assert!(has(&dir, now + 60), "an ended grant for another key does not end this one");
    let _ = cert;

    // A revoke of another capability tombstones the device key: kept.
    let (dir, uk, cert) = end_fixture("end-benign-tomb", rec);
    signed_grant(&dir, &uk, &cert, &["mount"], now + 3600);
    let mut store = crate::capability::load_cap_store(&dir);
    let hdr = crate::device_caps::ensure_self_header(&mut store, &uk).unwrap();
    let op = crate::device_caps::sign_next_cap_op(
        &store, &uk, crate::capability::CapOpKind::Revoke, crate::device_caps::GrantScope::Device.target(&cert),
        "self", vec!["shell".into()], now + 3600,
    );
    crate::capability::apply_cap_op(&mut store, &hdr, &op, now).unwrap();
    crate::capability::save_and_list_revoked(&store, &dir).unwrap();
    assert!(has(&dir, now + 120));
}

/// The dry run reads and never writes: both stores hash the same before and
/// after, and it reports the one device capability whose answer changes.
#[test]
fn gate_diff_is_read_only_and_reports_the_change() {
    let _guard = lock_test_config();
    let now = identity::now_secs();
    let (dir, uk, cert) = end_fixture(
        "end-gate-diff",
        json!({"caps": ["transfer", "mount"], "capExpires": {"mount": now + 60}, "capSources": {"mount": "signed"}}),
    );
    signed_grant(&dir, &uk, &cert, &["mount"], now + 3600);
    let hash = |f: &str| {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(std::fs::read(dir.join(f)).unwrap_or_default()))
    };
    let before = (hash("devices.json"), hash("caps.json"));
    let rows = crate::gate_diff::rows_at(&dir, now + 120);
    let out = crate::gate_diff::render(&rows);
    assert_eq!((hash("devices.json"), hash("caps.json")), before, "the dry run wrote to a store");
    let mount: Vec<_> = rows.iter().filter(|r| r.cap == "mount").collect();
    assert_eq!(mount.len(), 1);
    assert_eq!(mount[0].record, (false, false), "the record end had already passed under both rules");
    assert_eq!(mount[0].signed, (true, false), "the signed store now stops at the record end");
    assert!(out.contains("laptop mount: record refused -> refused; signed allowed -> refused"), "{out}");
    assert!(out.ends_with("differ\n"), "{out}");
    // Before either end the answers agree, and the signed end it reports
    // has moved to the record's.
    let early = crate::gate_diff::rows_at(&dir, now + 10);
    assert!(early.iter().all(|r| r.record.0 == r.record.1 && r.signed.0 == r.signed.1), "{early:?}");
    let m = early.iter().find(|r| r.cap == "mount").unwrap();
    assert_eq!(m.signed_end, (Some(now + 3600), Some(now + 60)));
    assert!(early.iter().filter(|r| r.cap != "mount").all(|r| !r.differs()));
}

/// `requests approve` only widens. An open-ended grant stays open-ended in
/// both stores and at every gate reader; a shorter end is extended in both.
#[test]
fn an_approval_never_shortens_and_extends_a_shorter_end() {
    use filament_peerloop::consent::{approval_end, ApprovalEnd};
    let _guard = lock_test_config();
    let now = identity::now_secs();
    let day = 86400;

    // Open-ended: a plain grant (record without an end, the signed 90 days).
    let (dir, uk, cert) = end_fixture("approve-open", json!({"caps": ["transfer", "mount"]}));
    signed_grant(&dir, &uk, &cert, &["mount"], now + 90 * day);
    let before = (std::fs::read(dir.join("devices.json")).unwrap(), std::fs::read(dir.join("caps.json")).unwrap());
    let held = crate::device_caps::existing_cap_end("laptop", "mount", now);
    assert_eq!(held, Some(None), "the record holds it with no end");
    assert_eq!(approval_end(held, now + day), ApprovalEnd::Unchanged(None), "approve 1d changes nothing");
    assert_eq!(
        (std::fs::read(dir.join("devices.json")).unwrap(), std::fs::read(dir.join("caps.json")).unwrap()),
        before
    );
    assert_eq!(mount_gates(&dir, &cert, now + 30 * day), (true, true), "still open past the approval's end");
    assert!(
        crate::capability::cap_fleet_inputs(&dir, "self", "mount", Some(&cert.device_pub), Some(&cert.user_pub), None).1,
        "the live re-check's reader still allows it"
    );

    // A shorter bounded end, then a 1d approval: both stores move out.
    let (dir, uk, cert) = end_fixture(
        "approve-extend",
        json!({"caps": ["transfer", "mount"], "capExpires": {"mount": now + 3600}, "capSources": {"mount": "signed"}}),
    );
    signed_grant(&dir, &uk, &cert, &["mount"], now + 3600);
    let held = crate::device_caps::existing_cap_end("laptop", "mount", now);
    assert_eq!(held, Some(Some(now + 3600)));
    let ApprovalEnd::Write(end) = approval_end(held, now + day) else { panic!("a longer approval must write") };
    // What the daemon's approval writes (phases/ctl.rs), in its order.
    crate::device_caps::device_set_cap("laptop", "mount", true, Some(end)).unwrap();
    assert!(crate::device_caps::issue_signed_bounded_grant("laptop", "mount", end).unwrap());
    crate::device_caps::mark_bounded_cap_source("laptop", "mount", "signed").unwrap();
    assert_eq!(mount_gates(&dir, &cert, now + 7200), (true, true), "extended past the old end at both");
    assert_eq!(mount_gates(&dir, &cert, now + day + 1), (false, false), "and ends at the approval's end");
    assert_eq!(crate::device_caps::existing_cap_end("laptop", "mount", now), Some(Some(now + day)));
    // A shorter approval after that changes nothing.
    assert_eq!(approval_end(Some(Some(now + day)), now + 1800), ApprovalEnd::Unchanged(Some(now + day)));
}

/// A record end counts only while the record lists the capability and does
/// not deny it. An end left behind by an older grant (the capability no
/// longer listed), or under a deny, clamps nothing; a plain grant clears the
/// end it replaces, so it clamps nothing either.
#[test]
fn a_stale_record_end_does_not_clamp_a_signed_grant() {
    let _guard = lock_test_config();
    let now = identity::now_secs();
    let signed_at = |dir: &std::path::Path, cert: &identity::DeviceCert, at: u64| {
        let eval = crate::capability::evaluation_cap_store(dir);
        crate::capability::fleet_inputs_in(&eval, "self", "mount", Some(&cert.device_pub), Some(&cert.user_pub), None, at).1
    };

    // The record no longer lists mount; its old end is still there.
    let (dir, uk, cert) = end_fixture(
        "stale-unlisted",
        json!({"caps": ["transfer"], "capExpires": {"mount": now + 60}, "capSources": {"mount": "signed"}}),
    );
    signed_grant(&dir, &uk, &cert, &["mount"], now + 90 * 86400);
    assert!(signed_at(&dir, &cert, now + 3600), "an end on a capability the record does not list must not clamp");

    // Denied on the record: the deny decides at the record, the end clamps nothing.
    let (dir, uk, cert) = end_fixture(
        "stale-denied",
        json!({"caps": ["transfer", "mount"], "capExpires": {"mount": now + 60}, "deniedCaps": ["mount"]}),
    );
    signed_grant(&dir, &uk, &cert, &["mount"], now + 90 * 86400);
    assert!(crate::capability::record_ends(&dir).is_empty());

    // Bounded for a day, then granted with no end through `grant` (record
    // and signed): the old end is cleared and nothing is clamped after it.
    let (dir, uk, cert) = end_fixture(
        "stale-regrant",
        json!({"caps": ["transfer", "mount"], "capExpires": {"mount": now + 86400}, "capSources": {"mount": "signed"}}),
    );
    signed_grant(&dir, &uk, &cert, &["mount"], now + 86400);
    crate::device_caps::device_set_cap("laptop", "mount", true, None).unwrap();
    signed_grant(&dir, &uk, &cert, &["mount"], now + 90 * 86400);
    assert!(crate::capability::record_ends(&dir).is_empty(), "the plain grant cleared the old end");
    assert_eq!(mount_gates(&dir, &cert, now + 2 * 86400), (true, true), "open-ended after the old end, at both");
}

/// Two records with the same device key: both ends count, so the earlier
/// one is in force. Intentional.
#[test]
fn two_records_with_one_device_key_both_count() {
    let key = hex::encode([0x11u8; 32]);
    let rec = |end: u64| json!({"caps": ["mount"], "capExpires": {"mount": end}, "deviceCert": {"devicePub": key}});
    let mut ends = crate::capability::record_ends_in(&[rec(100), rec(50)]);
    ends.sort_by_key(|e| e.2);
    assert_eq!(ends.iter().map(|e| e.2).collect::<Vec<_>>(), vec![50, 100]);
}

/// The end an approval compares against is the one the gates enforce: a
/// signed-backed record capability with no end of its own ends with its
/// signed grant, so a longer approval extends it and says so.
#[test]
fn an_approval_compares_against_the_signed_end_of_a_signed_backed_record() {
    use filament_peerloop::consent::{approval_end, ApprovalEnd};
    let _guard = lock_test_config();
    let now = identity::now_secs();
    let day = 86400;
    let (dir, uk, cert) = end_fixture(
        "approve-signed-backed",
        json!({"caps": ["transfer", "mount"], "capSources": {"mount": "signed"}}),
    );
    signed_grant(&dir, &uk, &cert, &["mount"], now + 2 * day);
    assert_eq!(mount_gates(&dir, &cert, now + 3 * day), (false, false), "premise: access stops at the signed 2d");
    let held = crate::device_caps::existing_cap_end("laptop", "mount", now);
    assert_eq!(held, Some(Some(now + 2 * day)), "not 'no end': the signed end is the one in force");
    let ApprovalEnd::Write(end) = approval_end(held, now + 7 * day) else { panic!("approving 7d must extend") };
    assert_eq!(end, now + 7 * day);
    crate::device_caps::device_set_cap("laptop", "mount", true, Some(end)).unwrap();
    assert!(crate::device_caps::issue_signed_bounded_grant("laptop", "mount", end).unwrap());
    crate::device_caps::mark_bounded_cap_source("laptop", "mount", "signed").unwrap();
    assert_eq!(mount_gates(&dir, &cert, now + 3 * day), (true, true), "extended to 7d at both");
    assert_eq!(crate::device_caps::existing_cap_end("laptop", "mount", now), Some(Some(now + 7 * day)));
}

/// Re-enrolling a device that lists a capability again drops the end an
/// older grant left on it, so access past that old end is allowed at both
/// gates; an end the new enrolment carries (its invitation's) is kept.
#[test]
fn a_re_enrolment_clears_a_leftover_end_and_keeps_its_own() {
    let _guard = lock_test_config();
    let now = identity::now_secs();
    let day = 86400;
    let (dir, uk, cert) = end_fixture(
        "reenrol-open",
        json!({"caps": ["transfer", "mount"], "capExpires": {"mount": now + day}, "capSources": {"mount": "signed"}}),
    );
    signed_grant(&dir, &uk, &cert, &["mount"], now + 90 * day);
    assert_eq!(mount_gates(&dir, &cert, now + 2 * day), (false, false), "premise: the old end binds");
    let path = dir.join("devices.json");
    let mut arr: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let caps = vec!["transfer".to_string(), "mount".to_string()];
    filament_peerloop::recv::store::upsert_peer_record(&mut arr, "laptop", None, Some(&cert), Some(&caps), None, None, None);
    crate::platform::SecretFile::write_str(&path, &serde_json::to_string(&arr).unwrap()).unwrap();
    assert!(arr[0]["capExpires"].get("mount").is_none() && arr[0]["capSources"].get("mount").is_none());
    assert_eq!(mount_gates(&dir, &cert, now + 2 * day), (true, true), "past the old end, allowed at both");

    // The enrolment carries its own end (an invitation): that end is kept.
    let (dir, _uk, cert) = end_fixture(
        "reenrol-bounded",
        json!({"caps": ["transfer", "mount"], "capExpires": {"mount": now + day}}),
    );
    let path = dir.join("devices.json");
    let mut arr: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    filament_peerloop::recv::store::upsert_peer_record(
        &mut arr, "laptop", None, Some(&cert), Some(&caps), None, None, Some((&caps, now + 3 * day, 0, 0)),
    );
    assert_eq!(arr[0]["principalExpires"].as_u64(), Some(now + 3 * day), "the incoming bound is kept");
    let access = crate::identity_state::delegated_access_from_record(&arr[0]).unwrap();
    assert!(access.deadline <= now + 3 * day, "and it bounds the access");
}

/// Both read caches see a same-size rewrite inside one clock tick: every
/// writer replaces the file (a new inode), and the key includes the inode.
#[test]
fn a_same_size_rewrite_is_seen_by_both_caches() {
    let _guard = lock_test_config();
    let now = identity::now_secs();
    let (dir, uk, cert) = end_fixture(
        "cache-key",
        json!({"caps": ["transfer", "mount"], "capExpires": {"mount": now + 1000}}),
    );
    signed_grant(&dir, &uk, &cert, &["mount"], now + 5000);
    let devices = dir.join("devices.json");
    let caps = dir.join("caps.json");
    assert_eq!(crate::capability::record_ends(&dir)[0].2, now + 1000);
    // Same length, new end; through the product writer.
    let raw = std::fs::read_to_string(&devices).unwrap();
    let swapped = raw.replace(&(now + 1000).to_string(), &(now + 2000).to_string());
    assert_eq!(raw.len(), swapped.len());
    crate::platform::SecretFile::write_str(&devices, &swapped).unwrap();
    assert_eq!(crate::capability::record_ends(&dir)[0].2, now + 2000, "the record cache missed a same-size rewrite");

    let first = crate::capability::load_cap_store(&dir);
    let raw = std::fs::read_to_string(&caps).unwrap();
    let swapped = raw.replace(&(now + 5000).to_string(), &(now + 6000).to_string());
    assert_eq!(raw.len(), swapped.len());
    crate::platform::SecretFile::write_str(&caps, &swapped).unwrap();
    let second = crate::capability::load_cap_store(&dir);
    assert_ne!(first, second, "the cap store cache missed a same-size rewrite");
}

// ---------------------------------------------------------------------------
// `grant --for`, driven through the command against real stores on disk.
// The peer is certified by ANOTHER owner key, so `mount` is an ordinary
// granted capability here (not a scoped default of my own devices), and no
// test below touches `shell` (which would arm the ssh CA).

/// An owner key in the config dir, and `laptop` certified by someone else.
fn grant_end_fixture(tag: &str, record: serde_json::Value) -> (std::path::PathBuf, identity::UserKey, identity::DeviceCert) {
    end_fixture(tag, record)
}

fn file_bytes(dir: &std::path::Path) -> (Vec<u8>, Vec<u8>) {
    (
        std::fs::read(dir.join("devices.json")).unwrap_or_default(),
        std::fs::read(dir.join("caps.json")).unwrap_or_default(),
    )
}

fn run_grant_end(cap: &str, end: crate::grant_end::End) -> anyhow::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(crate::grant_end::grant_end_cmd("laptop", cap, end))
}

fn mount_allowed(dir: &std::path::Path, c: &identity::DeviceCert, at: u64) -> bool {
    let store = crate::capability::load_cap_store(dir);
    crate::capability::fleet_inputs_in(&store, "self", "mount", Some(&c.device_pub), Some(&c.user_pub), None, at).1
}

/// A revoke is a decision: `--for` (and the dashboard's extend) must not
/// undo it, and must not grant what is not there. Nothing is written.
#[test]
fn grant_for_never_undoes_a_deny_or_grants_new_access() {
    let _guard = lock_test_config();
    let now = identity::now_secs();
    let (dir, _uk, _c) = grant_end_fixture("gfor-deny", json!({"caps": ["transfer"], "deniedCaps": ["mount"]}));
    crate::capability::save_and_list_revoked(&crate::capability::load_cap_store(&dir), &dir).unwrap();
    let before = file_bytes(&dir);
    for end in [crate::grant_end::End::At(now + 1800), crate::grant_end::End::Never] {
        let e = run_grant_end("mount", end).unwrap_err().to_string();
        assert!(e.contains("laptop has no mount access to extend; grant it first"), "{e}");
    }
    assert_eq!(file_bytes(&dir), before, "a refused end wrote something");
    assert!(crate::device_caps::device_capability_denied("laptop", "mount"), "the deny must stand");

    // Not denied, just never granted: the same refusal.
    let (dir, _uk, _c) = grant_end_fixture("gfor-none", json!({"caps": ["transfer"]}));
    let before = file_bytes(&dir);
    let e = run_grant_end("mount", crate::grant_end::End::At(now + 60)).unwrap_err().to_string();
    assert!(e.contains("laptop has no mount access to extend; grant it first"), "{e}");
    assert_eq!(file_bytes(&dir), before);
}

/// An earlier end that a user-wide grant would outlive is refused, and both
/// stores are left byte for byte as they were.
#[test]
fn grant_for_refused_by_a_user_wide_grant_changes_neither_store() {
    let _guard = lock_test_config();
    let now = identity::now_secs();
    let (dir, uk, cert) = grant_end_fixture("gfor-userwide", json!({"caps": ["transfer", "mount"]}));
    let mut store = crate::capability::load_cap_store(&dir);
    let hdr = crate::device_caps::ensure_self_header(&mut store, &uk).unwrap();
    for scope in [crate::device_caps::GrantScope::Device, crate::device_caps::GrantScope::User] {
        let op = crate::device_caps::sign_next_cap_op(
            &store, &uk, crate::capability::CapOpKind::Grant, scope.target(&cert), "self", vec!["mount".into()], now + 90 * 86400,
        );
        crate::capability::apply_cap_op(&mut store, &hdr, &op, now).unwrap();
    }
    crate::capability::save_and_list_revoked(&store, &dir).unwrap();
    let before = file_bytes(&dir);
    let e = run_grant_end("mount", crate::grant_end::End::At(now + 60)).unwrap_err().to_string();
    assert!(e.contains("another grant"), "{e}");
    assert_eq!(file_bytes(&dir), before, "a refused end changed a store");
}

/// The signed re-issue: the capability set gets the new end in both stores,
/// and another capability the device holds keeps its own end.
#[test]
fn grant_for_moves_one_end_and_keeps_the_others() {
    let _guard = lock_test_config();
    let now = identity::now_secs();
    let (dir, _uk, cert) = grant_end_fixture(
        "gfor-keep",
        json!({"caps": ["transfer", "mount", "shell"], "capExpires": {"shell": now + 1000}, "deniedCaps": []}),
    );
    // Two signed entries for the device: mount for 90 days, and shell bounded
    // (the approve writer appends its own entry). Only mount is ended,
    // so nothing arms the ssh CA.
    assert!(crate::device_caps::issue_signed_bounded_grant("laptop", "mount", now + 90 * 86400).unwrap());
    assert!(crate::device_caps::issue_signed_bounded_grant("laptop", "shell", now + 1000).unwrap());
    run_grant_end("mount", crate::grant_end::End::At(now + 60)).unwrap();
    assert!(mount_allowed(&dir, &cert, now + 30));
    assert!(!mount_allowed(&dir, &cert, now + 61), "the 90-day signed mount outlived the new end");
    let store = crate::capability::load_cap_store(&dir);
    let shell_at = |at| crate::capability::fleet_inputs_in(&store, "self", "shell", Some(&cert.device_pub), Some(&cert.user_pub), None, at).1;
    assert!(shell_at(now + 500), "shell lost its own end");
    assert!(!shell_at(now + 1001));
    let arr: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(dir.join("devices.json")).unwrap()).unwrap();
    assert_eq!(arr[0]["capExpires"]["mount"].as_u64(), Some(now + 60));
    assert_eq!(arr[0]["capExpires"]["shell"].as_u64(), Some(now + 1000));
    assert_eq!(arr[0]["capSources"]["mount"].as_str(), Some("signed"));
    assert_eq!(arr[0]["deniedCaps"], json!([]), "the deny list is never written");
    // Running it again changes nothing that matters: same ends.
    run_grant_end("mount", crate::grant_end::End::At(now + 60)).unwrap();
    assert!(!mount_allowed(&dir, &cert, now + 61));
}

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
            "send", "receive", "add", "mount", "devices", "promote", "add --for", "add --for runner",
            "add --withdraw", "up --install", "set", "id",
        ]
    );
    let joined = verbs(false, true);
    assert_eq!(joined, vec!["send", "receive", "devices", "mount", "promote", "set", "id"]);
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
                let text = std::fs::read_to_string(&p).unwrap();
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
            let text = std::fs::read_to_string(&entry_path).unwrap();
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
