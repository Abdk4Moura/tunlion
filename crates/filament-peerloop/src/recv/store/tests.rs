use super::*;
use ring::signature::KeyPair;


#[test]
fn stale_provisional_identities_are_collected_and_fresh_ones_kept() {
    let dir = std::env::temp_dir().join(format!("fil-st-{}-{}", std::process::id(), line!()));
    std::fs::create_dir_all(&dir).unwrap();
    let now = 10_000_000u64;
    let write = |name: &str, at: u64| {
        std::fs::write(
            dir.join(format!("provisional_{name}.json")),
            serde_json::json!({"label": name, "storedAt": at}).to_string(),
        )
        .unwrap();
    };
    write("peer-old", now - PROVISIONAL_TTL_SECS - 1);
    write("peer-older", 1);
    write("peer-fresh", now - 5);
    crate::recv::store::write_devices_json(&dir, b"[]").unwrap();
    assert_eq!(sweep_stale_provisional(&dir, now), 2);
    assert!(
        dir.join("provisional_peer-fresh.json").exists(),
        "a live session keeps its record"
    );
    assert!(!dir.join("provisional_peer-old.json").exists());
    assert!(
        dir.join(DEVICES_FILE).exists(),
        "only provisional records are swept"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_store_is_rooted_at_its_instance_directory() {
    let dir = std::env::temp_dir().join(format!("fil-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = DeviceStore::open(&dir);
    store
        .devices_upsert_atomic(
            "alpha",
            Some(&"a".repeat(64)),
            None,
            Some(&["transfer".to_string()]),
            None,
            None,
            None,
            false,
        )
        .unwrap();
    assert_eq!(
        store.devices_load(),
        vec![("alpha".to_string(), "a".repeat(64))]
    );
    assert_eq!(store.device_name_for_pub(&[0u8; 32]), None);
    let other = DeviceStore::open(dir.join("other"));
    assert!(
        other.devices_load().is_empty(),
        "instances do not share a root"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sanitize_device_name_strips_escape_junk() {
    let dirty = "\u{1b}[?1;2c\u{1b}[?1;2c\u{1b}[>0;276;0cpixel";
    assert_eq!(sanitize_device_name(dirty), "pixel");
    assert_eq!(sanitize_device_name("  lap\u{7}top \n"), "laptop");
    assert_eq!(sanitize_device_name("someone@studio"), "someone@studio");
}

/// A record never goes by a device key name: a proposed name of 20 to 64 hex
/// characters is stored with `-device` appended, so `exec <key name>` can only
/// mean the device holding that key. Shorter hex is an ordinary name.
#[test]
fn a_key_name_shaped_device_name_is_never_stored_as_is() {
    let key_name = "04531072c5bb18c0a89e";
    assert_eq!(sanitize_device_name(key_name), "04531072c5bb18c0a89e-device");
    assert_eq!(sanitize_device_name(&"ab".repeat(32)), format!("{}-device", "ab".repeat(32)));
    assert_eq!(sanitize_device_name(" \u{1b}[0m04531072C5BB18C0A89E "), "04531072C5BB18C0A89E-device");
    assert_eq!(sanitize_device_name("04531072c5bb18c0a89"), "04531072c5bb18c0a89", "19 hex is not a key name");
    assert!(!crate::device_ref::DeviceRef::is_key_name(&sanitize_device_name(key_name)));
}

#[cfg(test)]
mod receive_history_tests {
    use super::super::*;

    struct TestRoot(PathBuf);
    impl TestRoot {
        fn new() -> Self {
            let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
            let path = std::env::temp_dir().join(format!("receive-history-{}-{nonce}", std::process::id()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TestRoot {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    fn receipt(index: u64) -> ReceivedFileRecord {
        ReceivedFileRecord {
            time: index, peer: Some("sender".into()), file: "offered.txt".into(),
            stored: Some("/inbox/offered.1.txt".into()), bytes: 42,
            sha256: Some("ab".repeat(32)), ok: true,
        }
    }

    #[test]
    fn verified_receive_facts_are_bounded_and_preserve_stored_name_and_digest() {
        let root = TestRoot::new();
        let store = TransferStore::open(root.path());
        assert!(!root.path().join(TRANSFERS_FILE).exists());
        for index in 0..201 { store.record_received_file(&receipt(index)).unwrap(); }
        let rows: Vec<Value> = serde_json::from_slice(&std::fs::read(root.path().join(TRANSFERS_FILE)).unwrap()).unwrap();
        assert_eq!(rows.len(), 200);
        assert_eq!(rows[0]["time"], 1);
        assert_eq!(rows[199]["stored"], "/inbox/offered.1.txt");
        assert_eq!(rows[199]["sha256"], "ab".repeat(32));
        assert_eq!(rows[199]["bytes"], 42);
        assert_eq!(rows[199]["direction"], "in");
        assert!(!root.path().join(OVERLAY_KEY_FILE).exists());
    }

    #[test]
    fn corrupt_history_is_preserved_and_error_is_not_a_successful_receipt() {
        let root = TestRoot::new();
        let path = root.path().join(TRANSFERS_FILE);
        std::fs::write(&path, "[").unwrap();
        assert!(TransferStore::open(root.path()).record_received_file(&receipt(1)).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[");
    }

    #[test]
    fn revocation_snapshot_is_fail_closed_and_prunes_only_absent_secrets() {
        let root = TestRoot::new();
        let store = DeviceStore::open(root.path());
        assert_eq!(
            store.revocation_snapshot(),
            Some((String::new(), String::new()))
        );
        // A missing store is empty content, so every held secret loses trust:
        // fail closed, never keep a secret a deleted store cannot vouch for.
        let mut held = vec![("a".into(), "s-a".into()), ("b".into(), "s-b".into())];
        assert_eq!(store.prune_held(&mut held).len(), 2);
        assert!(held.is_empty());

        crate::recv::store::write_devices_json(&root.path(), r#"[{"label":"a","secret":"s-a"}]"#)
        .unwrap();
        let mut held = vec![("a".into(), "s-a".into()), ("b".into(), "s-b".into())];
        assert_eq!(
            store.prune_held(&mut held),
            ["s-b".to_string()]
                .into_iter()
                .collect::<std::collections::HashSet<String>>()
        );
        assert_eq!(held, vec![("a".to_string(), "s-a".to_string())]);

        // A rename of the same secret follows the current name; it is not a
        // removal and must not leave the old name authorizing the new record.
        crate::recv::store::write_devices_json(&root.path(), r#"[{"label":"renamed","secret":"s-a"}]"#)
        .unwrap();
        let mut held = vec![("a".into(), "s-a".into())];
        assert!(store.prune_held(&mut held).is_empty());
        assert_eq!(held, vec![("renamed".to_string(), "s-a".to_string())]);

        crate::recv::store::write_devices_json(&root.path(), "not-json").unwrap();
        let mut held = vec![("a".into(), "s-a".into())];
        assert_eq!(store.revocation_snapshot(), None);
        assert!(store.prune_held(&mut held).is_empty());
        assert_eq!(held.len(), 1, "an unreadable store must remove nothing");
    }
}


#[cfg(test)]
mod store_guards {
    use super::super::*;
    use super::super::invitations::invitation_use_lock_path;
    use filament_cap::ephemeral::Reuse;
    use std::collections::HashSet;
    use serde_json::{json, Value};
    use std::sync::{Arc, Barrier};

    fn unique(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fil-guard-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn competing_writers_lose_no_update() {
        let root = unique("writers");
        let store = DeviceStore::open(&root);
        store
            .with_devices_mut(|arr| {
                arr.push(json!({"label": "base", "secret": "s0"}));
                Ok(())
            })
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let mut threads = Vec::new();
        for i in 0..2 {
            let store = store.clone();
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                store
                    .with_devices_mut(|arr| {
                        arr.push(json!({"label": format!("w{i}"), "secret": format!("s{i}")}));
                        Ok(())
                    })
                    .unwrap();
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        let names: Vec<String> = store
            .devices_records()
            .iter()
            .filter_map(|d| d["label"].as_str().map(str::to_string))
            .collect();
        assert!(names.contains(&"base".to_string()));
        assert!(names.contains(&"w0".to_string()));
        assert!(names.contains(&"w1".to_string()));
        let _ = std::fs::remove_dir_all(&root);
    }

    const RACE_ROOT_ENV: &str = "TUNLION_DEVICES_RACE_CHILD_ROOT";
    const RACE_ROLE_ENV: &str = "TUNLION_DEVICES_RACE_CHILD_ROLE";
    const RACE_GATE_ENV: &str = "TUNLION_DEVICES_RACE_CHILD_GATE";
    const RACE_READY_ENV: &str = "TUNLION_DEVICES_RACE_CHILD_READY";
    const RACE_EACH: u64 = 25;

    /// One writer process for [`liveness_stamps_and_verb_writes_lose_no_update`].
    /// A `verb` adds one to bravo's counter through `with_devices_mut` (what
    /// demote/promote do); a `stamp` writes charlie's lastSeen through
    /// `devices_touch_at` (what the daemon's liveness sweep does).
    #[test]
    fn devices_race_child() {
        let Some(root) = std::env::var_os(RACE_ROOT_ENV) else {
            // Ordinary test runs only collect this helper.
            return;
        };
        let role = std::env::var(RACE_ROLE_ENV).expect("child role env");
        let gate = PathBuf::from(std::env::var_os(RACE_GATE_ENV).expect("child gate env"));
        let ready = PathBuf::from(std::env::var_os(RACE_READY_ENV).expect("child ready env"));
        std::fs::write(&ready, b"ready").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !gate.exists() {
            assert!(std::time::Instant::now() < deadline, "parent did not release the gate");
            std::thread::yield_now();
        }
        let store = DeviceStore::open(PathBuf::from(root));
        for i in 0..RACE_EACH {
            if role == "verb" {
                store
                    .with_devices_mut(|arr| {
                        let d = arr.iter_mut().find(|d| d["label"] == "bravo").unwrap();
                        d["writes"] = json!(d["writes"].as_u64().unwrap() + 1);
                        Ok(())
                    })
                    .unwrap();
            } else {
                store.devices_touch_at("charlie", None, None, 1_000 + i).unwrap();
            }
        }
    }

    /// #238 at the layer the race lives in (#893). The daemon's liveness sweep
    /// stamps a live device while a CLI verb rewrites another record; both
    /// replace the WHOLE file, from different processes. Without the sidecar
    /// lock a writer that read before another's rename writes its stale copy
    /// back, and the other's update is gone though it reported success. The
    /// shell gate (devices-write-race-gates.sh) reaches that few-millisecond
    /// window only occasionally; this races independent processes directly.
    /// Processes, not threads: the atomic write's temp file is named per pid,
    /// so threads of one process would collide on it and fail for a reason
    /// the product never meets.
    #[test]
    fn liveness_stamps_and_verb_writes_lose_no_update() {
        let root = unique("sweep-race");
        let store = DeviceStore::open(&root);
        store
            .with_devices_mut(|arr| {
                arr.push(json!({"label": "bravo", "secret": "sb", "writes": 0}));
                arr.push(json!({"label": "charlie", "secret": "sc"}));
                Ok(())
            })
            .unwrap();
        let gate = root.join("start.gate");
        let exe = std::env::current_exe().unwrap();
        let roles = ["verb", "verb", "verb", "verb", "stamp", "stamp", "stamp", "stamp"];
        let mut children = Vec::new();
        for (i, role) in roles.iter().enumerate() {
            let ready = root.join(format!("child-{i}.ready"));
            let mut command = std::process::Command::new(&exe);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x08000000;
                command.creation_flags(CREATE_NO_WINDOW);
            }
            command
                .arg("--nocapture")
                .arg("--test-threads=1")
                .arg("--exact")
                .arg("recv::store::tests::store_guards::devices_race_child")
                .env(RACE_ROOT_ENV, &root)
                .env(RACE_ROLE_ENV, role)
                .env(RACE_GATE_ENV, &gate)
                .env(RACE_READY_ENV, &ready);
            match command.spawn() {
                Ok(child) => children.push((i, child, ready)),
                Err(e) => {
                    let _ = std::fs::write(&gate, b"go");
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                    for (_, mut child, _) in children {
                        let _ = wait_for_child(&mut child, deadline);
                    }
                    panic!("spawn race helper {i}: {e}");
                }
            }
        }
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut failures = Vec::new();
        for (i, _, ready) in &children {
            if !wait_for_file(ready, ready_deadline) {
                failures.push(format!("helper {i} never announced ready"));
            }
        }
        std::fs::write(&gate, b"go").unwrap();
        let run_deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        for (i, mut child, _) in children {
            let status = wait_for_child(&mut child, run_deadline);
            if !status.as_ref().is_some_and(|s| s.success()) {
                failures.push(format!("helper {i} ({}) did not exit cleanly: {status:?}", roles[i]));
            }
        }
        assert!(failures.is_empty(), "the race did not run as built: {failures:?}");
        let writes = store
            .devices_records()
            .iter()
            .find(|d| d["label"] == "bravo")
            .and_then(|d| d["writes"].as_u64());
        assert_eq!(
            writes,
            Some(4 * RACE_EACH),
            "every reported-successful verb write must persist under concurrent liveness stamps"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_corrupt_store_is_refused_and_never_overwritten() {
        let root = unique("corrupt");
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join(DEVICES_FILE);
        let garbage = b"{garbage";
        crate::recv::store::write_devices_json(p.parent().unwrap(), garbage).unwrap();
        let store = DeviceStore::open(&root);
        let error = store.devices_remove("alpha").unwrap_err();
        assert!(error.downcast_ref::<CorruptStore>().is_some());
        assert_eq!(std::fs::read(&p).unwrap(), garbage);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A declined `--remember` and `devices forget` both remove a record; the
    /// backup written beside that removal held the removed secret, so the
    /// known-device gate's "nothing stored" was false on disk.
    #[test]
    fn a_removed_secret_does_not_survive_in_the_devices_backup() {
        let root = unique("devbak");
        std::fs::create_dir_all(&root).unwrap();
        let store = DeviceStore::open(&root);
        let p = store.devices_path();
        let (gone, kept) = ("ab".repeat(32), "cd".repeat(32));
        crate::recv::store::write_devices_json(p.parent().unwrap(), serde_json::to_string(&json!([
            {"label": "declinedev", "secret": gone},
            {"label": "laptop", "secret": kept},
            {"label": "browser-only"},
        ])).unwrap()).unwrap();
        store.devices_remove("declinedev").unwrap();
        let bak = std::fs::read_to_string(backup_path(&p)).unwrap();
        assert!(!bak.contains(&gone) && !bak.contains("declinedev"), "{bak}");
        assert!(bak.contains(&kept) && bak.contains("browser-only"), "the rest is still the last good copy: {bak}");
        // A rename keeps the secret, so the record stays restorable.
        store.with_devices_mut(|arr| { arr[0]["label"] = json!("laptop-2"); Ok(()) }).unwrap();
        let bak = std::fs::read_to_string(backup_path(&p)).unwrap();
        assert!(bak.contains(&kept) && bak.contains("\"laptop\""), "{bak}");
        let _ = std::fs::remove_dir_all(&root);
    }


    #[test]
    fn armed_state_needs_a_key_id_and_does_not_cross_instances() {
        let root = unique("armed");
        let a = root.join("a");
        let b = root.join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let future = cap_now_secs() + 600;
        std::fs::write(
            a.join(ARMED_FILE),
            json!([{"key_id": "aa".repeat(32), "expires": future}]).to_string(),
        )
        .unwrap();
        let store_a = ArmedStore::open(&a);
        let store_b = ArmedStore::open(&b);
        assert!(store_a.is_armed());
        assert!(!store_b.is_armed());

        std::fs::write(
            a.join(ARMED_FILE),
            json!([{"expires": future}]).to_string(),
        )
        .unwrap();
        assert!(
            !store_a.is_armed(),
            "an entry without a key id is not armed"
        );
        std::fs::write(
            a.join(ARMED_FILE),
            json!([{"key_id": "aa".repeat(32), "expires": cap_now_secs() - 1}]).to_string(),
        )
        .unwrap();
        assert!(!store_a.is_armed(), "an expired entry is not armed");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn owner_pub_falls_back_to_the_local_certificate_issuer() {
        let root = unique("owner-fallback");
        let store = DeviceStore::open(&root);
        use ring::signature::KeyPair;
        let user = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let cert = DeviceCert::certify_with(&user, [7u8; 32], now_secs(), 60).unwrap();
        store
            .write_local_device_cert_record(&json!({"label": "joined", "cert": cert.to_json()}))
            .unwrap();
        assert_eq!(
            store.owner_pub_for_resources(None),
            Some(user.public_key().as_ref().try_into().unwrap()),
            "a broken/unreadable overlay key must not hide the certificate issuer"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn one_engine_lease_per_root_and_a_dropped_lease_can_be_retaken() {
        let root = unique("lease");
        let a = DeviceStore::open(&root);
        let b = DeviceStore::open(&root);
        let held = a.try_acquire_engine_lease().unwrap().expect("first lease");
        assert!(b.try_acquire_engine_lease().unwrap().is_none());
        drop(held);
        assert!(b.try_acquire_engine_lease().unwrap().is_some());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// #917 with the window held open: a process forked while the lease is
    /// held (any thread's spawn, before its exec) keeps a copy of the lock's
    /// descriptor. Dropping the lease must still release it at once, as it
    /// does for an engine whose embedder spawns processes on other threads.
    /// The child only blocks in `pause` (async-signal-safe) and never execs,
    /// which is the fork-to-exec window made as long as the test needs.
    #[cfg(unix)]
    #[test]
    fn a_dropped_lease_is_free_while_a_forked_child_holds_its_descriptor() {
        let root = unique("lease-fork");
        let a = DeviceStore::open(&root);
        let b = DeviceStore::open(&root);
        let held = a.try_acquire_engine_lease().unwrap().expect("first lease");
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            loop {
                unsafe { libc::pause() };
            }
        }
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert!(b.try_acquire_engine_lease().unwrap().is_none(), "the lease is held");
            drop(held);
            assert!(
                b.try_acquire_engine_lease().unwrap().is_some(),
                "a dropped lease must be free although a forked child still holds a copy of its descriptor"
            );
        }));
        unsafe {
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, std::ptr::null_mut(), 0);
        }
        let _ = std::fs::remove_dir_all(&root);
        if let Err(e) = outcome {
            std::panic::resume_unwind(e);
        }
    }

    #[test]
    fn a_durable_invitation_use_survives_a_fresh_store() {
        let root = unique("invitation-use");
        let first = DeviceStore::open(&root);
        first
            .record_invitation_use("key", &Reuse::Once, 1_000, 10)
            .unwrap();
        // A restart is a fresh store over the same root: nothing in memory.
        let second = DeviceStore::open(&root);
        assert_eq!(
            second.record_invitation_use("key", &Reuse::Once, 1_000, 11),
            Err(InvitationRefusal::AlreadyUsed)
        );
        assert_eq!(
            second.record_invitation_use("other", &Reuse::Once, 1_000, 11),
            Ok(())
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_corrupt_used_invitation_file_fails_closed() {
        let root = unique("invitation-corrupt");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(USED_INVITATIONS_FILE), b"{garbage").unwrap();
        let store = DeviceStore::open(&root);
        assert_eq!(
            store.record_invitation_use("key", &Reuse::Once, 1_000, 10),
            Err(InvitationRefusal::Unverifiable)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    // ------------------------------------------------ invitation withdrawal --

    #[test]
    fn a_withdrawn_reusable_invitation_is_refused_and_stays_refused_after_a_restart() {
        let root = unique("withdraw-reusable");
        let store = DeviceStore::open(&root);
        // `--reuse forever`: no count can ever run out, so only withdrawal
        // stops it. One claim first, the shape the owner reported.
        assert_eq!(store.record_invitation_use("k", &Reuse::Reusable, 10_000, 100), Ok(()));
        assert_eq!(store.withdraw_invitation("k", 10_000, 101), Ok(()));
        assert_eq!(
            store.record_invitation_use("k", &Reuse::Reusable, 10_000, 102),
            Err(InvitationRefusal::Withdrawn)
        );
        // A restart is a fresh store over the same root: nothing in memory.
        let reopened = DeviceStore::open(&root);
        assert_eq!(reopened.invitation_withdrawn("k", 103), Ok(true));
        assert_eq!(
            reopened.record_invitation_use("k", &Reuse::Reusable, 10_000, 103),
            Err(InvitationRefusal::Withdrawn)
        );
        // The use already counted is kept, not reset by the withdrawal.
        let ledger = reopened.invitation_ledger(104);
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].uses, 1);
        assert!(ledger[0].withdrawn);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_withdrawn_bounded_invitation_is_refused_with_uses_left_and_before_any_use() {
        let root = unique("withdraw-bounded");
        let store = DeviceStore::open(&root);
        assert_eq!(store.record_invitation_use("n", &Reuse::N(20), 10_000, 100), Ok(()));
        assert_eq!(store.withdraw_invitation("n", 10_000, 101), Ok(()));
        assert_eq!(
            store.record_invitation_use("n", &Reuse::N(20), 10_000, 102),
            Err(InvitationRefusal::Withdrawn)
        );
        // Never claimed at all: the withdrawal writes a line of its own.
        assert_eq!(store.invitation_withdrawn("fresh", 100), Ok(false));
        assert_eq!(store.withdraw_invitation("fresh", 10_000, 100), Ok(()));
        assert_eq!(
            store.record_invitation_use("fresh", &Reuse::Once, 10_000, 101),
            Err(InvitationRefusal::Withdrawn)
        );
        // Another invitation is unaffected.
        assert_eq!(store.record_invitation_use("other", &Reuse::Once, 10_000, 101), Ok(()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_withdrawal_lasts_to_the_signed_end_and_is_never_shortened() {
        let root = unique("withdraw-expiry");
        let store = DeviceStore::open(&root);
        // A use recorded with the signed expiry, then a withdrawal that names a
        // SHORTER one (a stale or wrong local copy): the line keeps the later
        // end, so the refusal cannot lapse while the invitation still verifies.
        assert_eq!(store.record_invitation_use("k", &Reuse::Reusable, 5_000, 100), Ok(()));
        assert_eq!(store.withdraw_invitation("k", 1_000, 101), Ok(()));
        assert_eq!(
            store.record_invitation_use("k", &Reuse::Reusable, 5_000, 4_999),
            Err(InvitationRefusal::Withdrawn),
            "one second before the signed end it is still refused"
        );
        assert_eq!(store.invitation_withdrawn("k", 4_999), Ok(true));
        // At the end the invitation itself no longer verifies (the enrolment
        // path checks that first), and the line is pruned like a count.
        assert_eq!(store.invitation_withdrawn("k", 5_000), Ok(false));
        assert!(store.invitation_ledger(5_000).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn counting_another_invitation_keeps_a_withdrawal() {
        let root = unique("withdraw-keep");
        let store = DeviceStore::open(&root);
        assert_eq!(store.withdraw_invitation("gone", 10_000, 100), Ok(()));
        // Every use rewrites the file; the rewrite must carry the flag along.
        for t in 0..3 {
            assert_eq!(store.record_invitation_use("live", &Reuse::Reusable, 10_000, 101 + t), Ok(()));
        }
        assert_eq!(
            store.record_invitation_use("gone", &Reuse::Reusable, 10_000, 200),
            Err(InvitationRefusal::Withdrawn)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn withdrawal_fails_closed_on_an_unreadable_file() {
        let root = unique("withdraw-corrupt");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(USED_INVITATIONS_FILE), b"{garbage").unwrap();
        let store = DeviceStore::open(&root);
        // The withdrawal says it did not happen and leaves the file alone.
        assert_eq!(
            store.withdraw_invitation("k", 10_000, 100),
            Err(InvitationRefusal::Unverifiable)
        );
        assert_eq!(
            std::fs::read(root.join(USED_INVITATIONS_FILE)).unwrap(),
            b"{garbage"
        );
        // And the in-flight check refuses rather than admits.
        assert_eq!(
            store.invitation_withdrawn("k", 100),
            Err(InvitationRefusal::Unverifiable)
        );
        // A `withdrawn` this store cannot read is not "not withdrawn".
        std::fs::write(
            root.join(USED_INVITATIONS_FILE),
            br#"[{"keyId":"k","uses":0,"expires":10000,"withdrawn":"yes"}]"#,
        )
        .unwrap();
        assert_eq!(
            store.record_invitation_use("k", &Reuse::Reusable, 10_000, 100),
            Err(InvitationRefusal::Unverifiable)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_root_has_nothing_withdrawn() {
        let root = unique("withdraw-none");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(DeviceStore::open(&root).invitation_withdrawn("k", 1), Ok(false));
    }

    #[test]
    fn a_withdrawal_racing_claims_is_ordered_by_the_lock() {
        // Many claimers over separate stores on one root (separate processes
        // in production), one withdrawal in the middle. Every claim that
        // returned Ok counted BEFORE the withdrawal: none is admitted after it.
        let root = unique("withdraw-race");
        std::fs::create_dir_all(&root).unwrap();
        let mut handles = Vec::new();
        for i in 0..16u64 {
            let root = root.clone();
            handles.push(std::thread::spawn(move || {
                let store = DeviceStore::open(&root);
                store.record_invitation_use("race", &Reuse::Reusable, 10_000, 100 + i)
            }));
        }
        {
            let store = DeviceStore::open(&root);
            store.withdraw_invitation("race", 10_000, 100).unwrap();
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let ok = results.iter().filter(|r| r.is_ok()).count() as u64;
        let ledger = DeviceStore::open(&root).invitation_ledger(0);
        assert_eq!(ledger.len(), 1);
        assert!(ledger[0].withdrawn);
        assert_eq!(ledger[0].uses, ok, "every admitted claim is counted, and none after the withdrawal");
        for r in &results {
            assert!(matches!(r, Ok(()) | Err(InvitationRefusal::Withdrawn)), "{r:?}");
        }
        assert_eq!(
            DeviceStore::open(&root).record_invitation_use("race", &Reuse::Reusable, 10_000, 500),
            Err(InvitationRefusal::Withdrawn)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_empty_directory_path_is_a_noop() {
        create_private_dir_all(Path::new("")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn nested_roots_are_private_and_existing_ancestors_are_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let root = unique("perms");
        let deep = root.join("a").join("b").join("c");
        create_private_dir_all(&deep).unwrap();
        for path in [root.join("a"), root.join("a").join("b"), deep] {
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o700,
                "{} must be owner-only",
                path.display()
            );
        }
        let existing = root.join("existing");
        std::fs::create_dir(&existing).unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();
        let child = existing.join("child");
        create_private_dir_all(&child).unwrap();
        assert_eq!(
            std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
            0o755,
            "an existing ancestor's mode is the user's choice"
        );
        assert_eq!(
            std::fs::metadata(&child).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    const CHILD_ROOT_ENV: &str = "TUNLION_INVITATION_LOCK_CHILD_ROOT";
    const CHILD_GATE_ENV: &str = "TUNLION_INVITATION_LOCK_CHILD_GATE";
    const CHILD_READY_ENV: &str = "TUNLION_INVITATION_LOCK_CHILD_READY";
    const CHILD_RESULT_ENV: &str = "TUNLION_INVITATION_LOCK_CHILD_RESULT";
    const CHILD_KEY_ENV: &str = "TUNLION_INVITATION_LOCK_CHILD_KEY";

    fn durable_uses(root: &Path, key: &str) -> Option<u64> {
        let raw = std::fs::read_to_string(root.join(USED_INVITATIONS_FILE)).ok()?;
        let entries: Vec<Value> = serde_json::from_str(&raw).ok()?;
        entries
            .iter()
            .find(|entry| entry["keyId"].as_str() == Some(key))
            .and_then(|entry| entry["uses"].as_u64())
    }

    fn durable_entry_count(root: &Path) -> usize {
        std::fs::read_to_string(root.join(USED_INVITATIONS_FILE))
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<Value>>(&raw).ok())
            .map_or(0, |entries| entries.len())
    }

    #[test]
    fn concurrent_stores_admit_a_once_invitation_exactly_once() {
        let root = unique("invitation-once-race");
        std::fs::create_dir_all(&root).unwrap();
        let writers = 16;
        let barrier = Arc::new(Barrier::new(writers));
        let mut threads = Vec::new();
        for _ in 0..writers {
            let store = DeviceStore::open(&root);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                store.record_invitation_use("shared-key", &Reuse::Once, 10_000, 100)
            }));
        }
        let mut admitted = 0usize;
        let mut refused = 0usize;
        for thread in threads {
            match thread.join().unwrap() {
                Ok(()) => admitted += 1,
                Err(InvitationRefusal::AlreadyUsed) => refused += 1,
                Err(other) => panic!("unexpected refusal: {other:?}"),
            }
        }
        assert_eq!(admitted, 1, "exactly one concurrent writer may admit");
        assert_eq!(refused, writers - 1);
        assert_eq!(durable_uses(&root, "shared-key"), Some(1));
        // A fresh instance proves the refusal is the durable count, not memory.
        let reopened = DeviceStore::open(&root);
        assert_eq!(
            reopened.record_invitation_use("shared-key", &Reuse::Once, 10_000, 101),
            Err(InvitationRefusal::AlreadyUsed)
        );
        assert_eq!(durable_uses(&root, "shared-key"), Some(1));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_stores_never_exceed_a_bounded_budget() {
        let root = unique("invitation-bounded-race");
        std::fs::create_dir_all(&root).unwrap();
        let writers = 16;
        let budget = 4;
        let barrier = Arc::new(Barrier::new(writers));
        let mut threads = Vec::new();
        for _ in 0..writers {
            let store = DeviceStore::open(&root);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                store.record_invitation_use("bounded-key", &Reuse::N(4), 10_000, 100)
            }));
        }
        let mut admitted = 0usize;
        let mut refused = 0usize;
        for thread in threads {
            match thread.join().unwrap() {
                Ok(()) => admitted += 1,
                Err(InvitationRefusal::UseLimitReached) => refused += 1,
                Err(other) => panic!("unexpected refusal: {other:?}"),
            }
        }
        assert_eq!(admitted, budget, "the durable budget must not be exceeded");
        assert_eq!(refused, writers - budget);
        assert_eq!(durable_uses(&root, "bounded-key"), Some(budget as u64));
        let reopened = DeviceStore::open(&root);
        assert_eq!(
            reopened.record_invitation_use("bounded-key", &Reuse::N(4), 10_000, 101),
            Err(InvitationRefusal::UseLimitReached)
        );
        assert_eq!(durable_uses(&root, "bounded-key"), Some(budget as u64));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_distinct_keys_do_not_lose_updates() {
        let root = unique("invitation-distinct-race");
        std::fs::create_dir_all(&root).unwrap();
        let writers = 12;
        let barrier = Arc::new(Barrier::new(writers));
        let mut threads = Vec::new();
        for i in 0..writers {
            let store = DeviceStore::open(&root);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                let key = format!("key-{i}");
                barrier.wait();
                let outcome = store.record_invitation_use(&key, &Reuse::Once, 10_000, 100);
                (key, outcome)
            }));
        }
        let mut keys = Vec::new();
        for thread in threads {
            let (key, outcome) = thread.join().unwrap();
            assert_eq!(outcome, Ok(()), "distinct key {key} must be admitted");
            keys.push(key);
        }
        assert_eq!(
            durable_entry_count(&root),
            writers,
            "no distinct-key update may be lost"
        );
        for key in keys {
            assert_eq!(durable_uses(&root, &key), Some(1));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn independent_roots_do_not_share_the_use_lock() {
        let first = unique("invitation-root-first");
        let second = unique("invitation-root-second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let mut threads = Vec::new();
        for root in [first.clone(), second.clone()] {
            let store = DeviceStore::open(&root);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                store.record_invitation_use("same-key", &Reuse::Once, 10_000, 100)
            }));
        }
        for thread in threads {
            assert_eq!(thread.join().unwrap(), Ok(()));
        }
        assert_eq!(durable_uses(&first, "same-key"), Some(1));
        assert_eq!(durable_uses(&second, "same-key"), Some(1));
        let _ = std::fs::remove_dir_all(&first);
        let _ = std::fs::remove_dir_all(&second);
    }

    fn wait_for_file(path: &Path, deadline: std::time::Instant) -> bool {
        while !path.exists() {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::yield_now();
        }
        true
    }

    fn wait_for_child(
        child: &mut std::process::Child,
        deadline: std::time::Instant,
    ) -> Option<std::process::ExitStatus> {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        return child.wait().ok();
                    }
                    std::thread::yield_now();
                }
                Err(_) => {
                    let _ = child.kill();
                    return child.wait().ok();
                }
            }
        }
    }

    #[test]
    fn used_invitation_lock_child() {
        let Some(root) = std::env::var_os(CHILD_ROOT_ENV) else {
            // Ordinary test runs only collect this helper; the parent test
            // below spawns this same binary with the environment set.
            return;
        };
        let gate = PathBuf::from(std::env::var_os(CHILD_GATE_ENV).expect("child gate env"));
        let ready = PathBuf::from(std::env::var_os(CHILD_READY_ENV).expect("child ready env"));
        let result = PathBuf::from(std::env::var_os(CHILD_RESULT_ENV).expect("child result env"));
        let key = std::env::var(CHILD_KEY_ENV).expect("child key env");
        // Announce that this independent process is alive and waiting BEFORE
        // the parent releases the gate, so the callers race and do not merely
        // run one after another.
        std::fs::write(&ready, b"ready").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !gate.exists() {
            if std::time::Instant::now() > deadline {
                panic!("parent did not release the process gate");
            }
            std::thread::yield_now();
        }
        let outcome = DeviceStore::open(PathBuf::from(root)).record_invitation_use(
            &key,
            &Reuse::Once,
            10_000,
            100,
        );
        let text = match outcome {
            Ok(()) => "ok".to_string(),
            Err(InvitationRefusal::AlreadyUsed) => "err:AlreadyUsed".to_string(),
            Err(other) => format!("err:unexpected:{other:?}"),
        };
        std::fs::write(result, text).unwrap();
    }

    #[test]
    fn the_use_lock_is_shared_by_independent_processes() {
        let root = unique("invitation-process-lock");
        std::fs::create_dir_all(&root).unwrap();
        let gate = root.join("start.gate");
        let exe = std::env::current_exe().unwrap();
        let key = "process-shared-key";
        let writers = 8usize;
        let mut children: Vec<(usize, std::process::Child, PathBuf, PathBuf)> = Vec::new();
        for i in 0..writers {
            let ready = root.join(format!("child-{i}.ready"));
            let result = root.join(format!("child-{i}.result"));
            let mut command = std::process::Command::new(&exe);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x08000000;
                command.creation_flags(CREATE_NO_WINDOW);
            }
            command
                .arg("--nocapture")
                .arg("--test-threads=1")
                .arg("used_invitation_lock_child")
                .env(CHILD_ROOT_ENV, &root)
                .env(CHILD_GATE_ENV, &gate)
                .env(CHILD_READY_ENV, &ready)
                .env(CHILD_RESULT_ENV, &result)
                .env(CHILD_KEY_ENV, key);
            match command.spawn() {
                Ok(child) => children.push((i, child, ready, result)),
                Err(e) => {
                    // Never leave already-spawned helpers spinning.
                    let _ = std::fs::write(&gate, b"go");
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                    for (_, mut child, _, _) in children {
                        let _ = wait_for_child(&mut child, deadline);
                    }
                    panic!("spawn lock helper {i}: {e}");
                }
            }
        }
        let pids: HashSet<u32> = children.iter().map(|(_, child, _, _)| child.id()).collect();
        assert_eq!(
            pids.len(),
            writers,
            "the helpers must be independent processes"
        );

        // Wait until every independent process has announced readiness, then
        // release them together. The deadline keeps a broken helper from
        // hanging the suite forever.
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut not_ready = Vec::new();
        for (i, _, ready, _) in &children {
            if !wait_for_file(ready, ready_deadline) {
                not_ready.push(*i);
            }
        }
        // Always release the gate: even a child that never announced still
        // has its own deadline, and the parent must reap every one.
        let gate_released = std::fs::write(&gate, b"go").is_ok();

        let run_deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        let mut admitted = 0usize;
        let mut already_used = 0usize;
        let mut failures = Vec::new();
        if !gate_released {
            failures.push("could not release the process gate".to_string());
        }
        for (i, mut child, _, result_path) in children {
            let status = wait_for_child(&mut child, run_deadline);
            let result = std::fs::read_to_string(&result_path).unwrap_or_default();
            let clean = status.as_ref().is_some_and(|status| status.success());
            if !clean {
                failures.push(format!(
                    "child {i} did not exit cleanly (status {status:?}, result {result:?})"
                ));
            }
            match result.as_str() {
                "ok" => admitted += 1,
                "err:AlreadyUsed" => already_used += 1,
                other => failures.push(format!("child {i} returned {other:?}")),
            }
        }
        if !not_ready.is_empty() || !failures.is_empty() {
            let _ = std::fs::remove_dir_all(&root);
            panic!("not ready: {not_ready:?}; failures: {failures:?}");
        }
        assert_eq!(
            admitted, 1,
            "exactly one process may admit a once-only invitation"
        );
        assert_eq!(
            already_used,
            writers - 1,
            "every loser must report the exact AlreadyUsed refusal"
        );
        assert_eq!(durable_uses(&root, key), Some(1));
        let reopened = DeviceStore::open(&root);
        assert_eq!(
            reopened.record_invitation_use(key, &Reuse::Once, 10_000, 101),
            Err(InvitationRefusal::AlreadyUsed)
        );
        assert_eq!(durable_uses(&root, key), Some(1));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_use_lock_that_cannot_be_taken_refuses_and_never_writes() {
        let root = unique("invitation-lock-fail");
        std::fs::create_dir_all(&root).unwrap();
        let data = root.join(USED_INVITATIONS_FILE);
        assert_eq!(
            invitation_use_lock_path(&data),
            root.join(USED_INVITATIONS_LOCK_FILE),
            "the sidecar name must match the published lock path"
        );
        let original = br#"[{"keyId":"key","uses":0,"expires":10000,"lastUsed":1}]"#;
        std::fs::write(&data, original).unwrap();
        // A directory at the sidecar path makes the exclusive open fail.
        std::fs::create_dir(root.join(USED_INVITATIONS_LOCK_FILE)).unwrap();
        let store = DeviceStore::open(&root);
        assert_eq!(
            store.record_invitation_use("key", &Reuse::Once, 10_000, 100),
            Err(InvitationRefusal::Unverifiable),
            "a lock that cannot be taken must fail closed"
        );
        assert_eq!(std::fs::read(&data).unwrap(), original);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn semantically_corrupt_use_entries_fail_closed_and_are_not_overwritten() {
        let root = unique("invitation-semantic-corrupt");
        std::fs::create_dir_all(&root).unwrap();
        let data = root.join(USED_INVITATIONS_FILE);
        let corrupt = [
            // No key id.
            r#"[{}]"#,
            // Missing or wrongly-typed uses (the old code read these as 0).
            r#"[{"keyId":"k","expires":10000}]"#,
            r#"[{"keyId":"k","uses":"1","expires":10000}]"#,
            r#"[{"keyId":"k","uses":-1,"expires":10000}]"#,
            r#"[{"keyId":"k","uses":1.5,"expires":10000}]"#,
            // Wrongly-typed key id / expiry.
            r#"[{"keyId":7,"uses":1,"expires":10000}]"#,
            r#"[{"keyId":"k","uses":1}]"#,
            r#"[{"keyId":"k","uses":1,"expires":"later"}]"#,
            // Not an object.
            r#"[1]"#,
            // Two counts for one invitation are ambiguous.
            r#"[{"keyId":"k","uses":0,"expires":10000},{"keyId":"k","uses":0,"expires":10000}]"#,
        ];
        let store = DeviceStore::open(&root);
        for body in corrupt {
            std::fs::write(&data, body).unwrap();
            assert_eq!(
                store.record_invitation_use("k", &Reuse::Once, 20_000, 100),
                Err(InvitationRefusal::Unverifiable),
                "semantically corrupt body {body}"
            );
            assert_eq!(
                std::fs::read_to_string(&data).unwrap(),
                body,
                "semantically corrupt body {body} must not be rewritten"
            );
        }
        // A valid u64 that would overflow the increment is also refused.
        let overflow = r#"[{"keyId":"k","uses":18446744073709551615,"expires":10000}]"#;
        std::fs::write(&data, overflow).unwrap();
        assert_eq!(
            store.record_invitation_use("k", &Reuse::Reusable, 20_000, 100),
            Err(InvitationRefusal::Unverifiable)
        );
        assert_eq!(std::fs::read_to_string(&data).unwrap(), overflow);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_normal_legacy_use_file_is_read_and_kept_in_the_same_format() {
        let root = unique("invitation-legacy");
        std::fs::create_dir_all(&root).unwrap();
        let data = root.join(USED_INVITATIONS_FILE);
        let legacy = r#"[
            {"keyId":"old","uses":2,"expires":10000,"lastUsed":5,"extra":"keep"},
            {"uses":0,"expires":20000,"keyId":"other"}
        ]"#;
        std::fs::write(&data, legacy).unwrap();
        let store = DeviceStore::open(&root);
        assert_eq!(
            store.record_invitation_use("other", &Reuse::N(2), 20_000, 100),
            Ok(())
        );
        let raw = std::fs::read_to_string(&data).unwrap();
        let entries: Vec<Value> = serde_json::from_str(&raw).unwrap();
        let old = entries
            .iter()
            .find(|entry| entry["keyId"].as_str() == Some("old"))
            .expect("the untouched entry stays");
        assert_eq!(old["uses"].as_u64(), Some(2));
        assert_eq!(old["expires"].as_u64(), Some(10_000));
        assert_eq!(old["extra"].as_str(), Some("keep"));
        let other = entries
            .iter()
            .find(|entry| entry["keyId"].as_str() == Some("other"))
            .expect("the used entry stays");
        assert_eq!(other["uses"].as_u64(), Some(1));
        assert_eq!(other["expires"].as_u64(), Some(20_000));
        let _ = std::fs::remove_dir_all(&root);
    }
}

mod sibling_mesh_standing {
    //! Fleet siblings on a JOINED device: the access store held here is the
    //! only voice on whether a sibling is a member. A roster file is not read.
    use super::super::*;
    use filament_id::DeviceCert;
    use serde_json::json;
    use tunlion_objects::{owner_fingerprint, CredKind, Credential, Object, PublicKey, Signed};
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    fn unique(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fil-sib-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct Joined {
        root: PathBuf,
        store: DeviceStore,
        owner: ring::signature::Ed25519KeyPair,
        sib: [u8; 32],
        phrase: RecoveryPhrase,
    }

    fn sign(phrase: &RecoveryPhrase, obj: Object) -> Signed {
        let sk = phrase.signing_key();
        let pk: PublicKey = sk.public_key();
        Signed::sign(obj, pk, |m| sk.sign(m).to_vec())
    }

    /// A joined device: its own certificate from `owner`, one sibling indexed
    /// the way a verified fleet-hello writes it (no pair secret), and an
    /// access store that enrols this device and the sibling.
    fn joined(tag: &str) -> Joined {
        let root = unique(tag);
        let store = DeviceStore::open(&root);
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[21u8; 32]).unwrap();
        let now = now_secs();
        let me = DeviceCert::certify_with(&owner, [1u8; 32], now, 3600).unwrap();
        store
            .write_local_device_cert_record(&json!({"label": "me", "cert": me.to_json()}))
            .unwrap();
        let sib = [2u8; 32];
        let sib_cert = DeviceCert::certify_with(&owner, sib, now, 3600).unwrap();
        crate::recv::store::write_devices_json(store.root(), serde_json::to_string(&json!([
                {"label": "sib", "deviceCert": sib_cert.to_json(), "caps": []},
            ]))
            .unwrap(),
        )
        .unwrap();
        let phrase = RecoveryPhrase::generate().unwrap();
        let pk = phrase.signing_key().public_key();
        let mut ps = crate::access_store::PersistentAccessStore::open(&root).unwrap();
        ps.set_root(owner_fingerprint(&pk)).unwrap();
        for o in [
            sign(&phrase, Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: pk.clone(), label: "p".into(), held_on: None } }),
            sign(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign(&phrase, Object::Enrol { device: [1u8; 32], until: None, name: Some("me".into()) }),
            sign(&phrase, Object::Enrol { device: sib, until: None, name: Some("sib".into()) }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        ps.mark_setup_complete_and_activate(&[1u8; 32]).unwrap();
        Joined { root, store, owner, sib, phrase }
    }

    /// The device at `root` in `j`'s mesh, under its own key `me`, enrolled
    /// or not: the same signed objects (the same genesis) on another device.
    fn same_mesh(j: &Joined, tag: &str, me: [u8; 32], enrolled: bool) -> DeviceStore {
        let root = unique(tag);
        let store = DeviceStore::open(&root);
        let cert = DeviceCert::certify_with(&j.owner, me, now_secs(), 3600).unwrap();
        store.write_local_device_cert_record(&json!({"label": "me", "cert": cert.to_json()})).unwrap();
        let pk = j.phrase.signing_key().public_key();
        let mut ps = crate::access_store::PersistentAccessStore::open(&root).unwrap();
        ps.set_root(owner_fingerprint(&pk)).unwrap();
        let src = crate::access_store::PersistentAccessStore::open_shared(&j.root).unwrap();
        // The genesis first: every other object is checked against its signer.
        let mut objs: Vec<_> = src.store().iter().map(|(_, s)| s.clone()).collect();
        objs.sort_by_key(|s| !matches!(s.object, Object::Genesis { .. }));
        for s in &objs {
            ps.insert_signed(s).unwrap();
        }
        if !enrolled {
            assert!(src.store().iter().all(|(_, s)| !matches!(&s.object, Object::Enrol { device, .. } if *device == me)));
        }
        // Only a store that enrols this device activates; one that does not
        // still holds the mesh (and its genesis) on disk.
        if enrolled {
            ps.mark_setup_complete_and_activate(&me).unwrap();
        }
        store
    }

    /// The fleet secret is the mesh's own: every enrolled member derives the
    /// same one from the genesis and replaces whatever file it held, so all
    /// meet on one fleet channel. Only an enrolled member: a device holding
    /// the genesis without being enrolled (a key joiner, a box that took the
    /// owner's mesh) or one the owner removed derives nothing and keeps its
    /// file. Admission never rests on it (the fleet-hello is verified against
    /// the store, `verified_hello`).
    #[test]
    fn every_enrolled_member_holds_the_meshs_own_fleet_secret() {
        let j = joined("fleet-rv");
        let sib = same_mesh(&j, "fleet-rv-sib", j.sib, true);
        sib.store_fleet_rv(&"11".repeat(32)).unwrap();
        let mine = j.store.sync_mesh_fleet_rv().expect("an enrolled member derives the secret");
        let theirs = sib.sync_mesh_fleet_rv().expect("an enrolled member derives the secret");
        assert_eq!(mine, theirs, "two members of one mesh meet on one fleet channel");
        assert_eq!(sib.fleet_rv().as_deref(), Some(mine.as_str()), "the stale secret was replaced");
        assert_eq!(j.store.fleet_rv_load_or_create().unwrap(), mine, "the owner hands out the same secret");
        let ps = crate::access_store::PersistentAccessStore::open_shared(&j.root).unwrap();
        assert_ne!(Some(mine.clone()), crate::authkey_access::mesh_channel(ps.store()), "never the channel name the server sees");
        drop(ps);

        let outsider = same_mesh(&j, "fleet-rv-out", [9u8; 32], false);
        outsider.store_fleet_rv(&"22".repeat(32)).unwrap();
        assert_eq!(outsider.sync_mesh_fleet_rv(), None, "holding the genesis without enrolment derives nothing");
        assert_eq!(outsider.fleet_rv(), Some("22".repeat(32)), "and its file is left as it was");

        let mut sps = crate::access_store::PersistentAccessStore::open(sib.root()).unwrap();
        sps.insert_signed(&sign(&j.phrase, Object::Remove { device: j.sib })).unwrap();
        drop(sps);
        assert_eq!(sib.sync_mesh_fleet_rv(), None, "a removed member derives nothing");

        let none = DeviceStore::open(unique("fleet-rv-none"));
        none.store_fleet_rv(&"33".repeat(32)).unwrap();
        assert_eq!(none.sync_mesh_fleet_rv(), None, "no mesh: nothing derived");
        assert_eq!(none.fleet_rv(), Some("33".repeat(32)));
        for r in [&j.root, sib.root(), outsider.root(), none.root()] {
            let _ = std::fs::remove_dir_all(r);
        }
    }

    /// A removed device's record does not come back: neither a write that
    /// adds one to devices.json (a pairing, an index entry) nor the record a
    /// proof it makes would leave (checked before the write). Another
    /// device's record is written as ever.
    #[test]
    fn a_removed_devices_record_is_never_written_again() {
        let j = joined("removed-rewrite");
        remove_sibling(&j);
        assert!(names(&j.store).is_empty(), "the Remove forgot the record");
        let sib_cert = DeviceCert::certify_with(&j.owner, j.sib, now_secs(), 3600).unwrap();
        j.store
            .with_devices_mut(|arr| {
                arr.push(json!({"label": "sib", "deviceCert": sib_cert.to_json(), "caps": []}));
                arr.push(json!({"label": "sib-paired", "secret": "s", "deviceKey": hex::encode(j.sib)}));
                arr.push(json!({"label": "other", "secret": "o", "deviceKey": hex::encode([3u8; 32])}));
                Ok(())
            })
            .unwrap();
        assert_eq!(names(&j.store), vec!["other"], "a removed device's record was written again");
        assert!(j.store.store_provisional_identity("peer-sid", &sib_cert).is_err(), "a removed device's proof leaves a record");
        assert!(j.store.load_provisional_identity("peer-sid").is_none());
        let other = DeviceCert::certify_with(&j.owner, [3u8; 32], now_secs(), 3600).unwrap();
        j.store.store_provisional_identity("peer-other", &other).unwrap();
        assert!(j.store.load_provisional_identity("peer-other").is_some());
        let _ = std::fs::remove_dir_all(&j.root);
    }

    fn remove_sibling(j: &Joined) {
        let mut ps = crate::access_store::PersistentAccessStore::open(&j.root).unwrap();
        ps.insert_signed(&sign(&j.phrase, Object::Remove { device: j.sib })).unwrap();
    }

    fn names(store: &DeviceStore) -> Vec<String> {
        store
            .devices_records()
            .iter()
            .filter_map(|r| r["label"].as_str().map(str::to_string))
            .collect()
    }

    /// Membership is judged at the CALLER's clock: the daemon passes the wall
    /// clock, the simulator its own, and a replay judges every object's window
    /// at the same instant. Far past the mesh window with nothing heard since,
    /// the same store, the same key, gives a different answer.
    #[test]
    fn membership_is_judged_at_the_callers_now() {
        let j = joined("callers-now");
        let temp = [3u8; 32];
        let t0 = now_secs();
        let mut ps = crate::access_store::PersistentAccessStore::open(&j.root).unwrap();
        ps.insert_signed(&sign(&j.phrase, Object::Enrol { device: temp, until: Some(t0 + 3600), name: None })).unwrap();
        drop(ps);
        assert!(j.store.sibling_admissible(&temp, t0), "inside its window it is admitted");
        assert!(
            !j.store.sibling_admissible(&temp, t0 + 7200),
            "the same store and key at a later caller's clock are outside the window"
        );
        assert!(j.store.sibling_admissible(&j.sib, t0), "an open-ended enrolment is unaffected");
        let _ = std::fs::remove_dir_all(&j.root);
    }

    /// The membership functions take `now`; none reads a clock of its own.
    #[test]
    fn no_membership_function_reads_a_clock() {
        let src = tunlion_source_scan::source!("../store.rs");
        for name in ["mesh_standing", "mesh_reader", "sibling_admissible", "sibling_recognized", "sibling_dial_targets", "device_cert_revoked", "device_record_revoked", "devices_records_at", "listed", "sibling_record_delisted"] {
            let at = src.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("fn {name}"));
            let sig_end = src[at..].find('{').unwrap() + at;
            assert!(src[at..sig_end].contains("now: u64"), "{name} takes the caller's now");
            // The body runs to the next `    pub fn ` / `    fn ` at this indent.
            let rest = &src[sig_end..];
            let end = rest.find("\n    pub fn ").into_iter().chain(rest.find("\n    fn ")).min().unwrap_or(rest.len());
            let body = &rest[..end];
            for clock in [concat!("now", "_secs()"), "SystemTime", "Instant::now"] {
                assert!(!body.contains(clock), "{name} reads a clock (`{clock}`) instead of its `now`");
            }
        }
    }

    #[test]
    fn an_enrolled_sibling_is_admissible_recognized_dialed_and_not_revoked() {
        let j = joined("enrolled");
        assert!(j.store.sibling_admissible(&j.sib, now_secs()));
        assert!(j.store.sibling_recognized(&j.sib, now_secs()));
        assert_eq!(j.store.sibling_dial_targets(now_secs()), vec![("sib".to_string(), j.sib)]);
        assert!(!j.store.device_cert_revoked(&j.sib, now_secs()));
        let _ = std::fs::remove_dir_all(&j.root);
    }

    /// One reading of "this record is revoked": the certificate marker or a
    /// durable device revoke. A record revoked only by its principal state
    /// reads revoked by its key too.
    #[test]
    fn a_record_revoked_by_its_principal_state_alone_reads_revoked_by_key() {
        let j = joined("principal-revoked");
        let mut arr: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(j.store.devices_path()).unwrap()).unwrap();
        arr[0]["principalState"] = json!(PRINCIPAL_STATE_REVOKED);
        std::fs::write(j.store.devices_path(), serde_json::to_string(&arr).unwrap()).unwrap();
        assert!(j.store.device_cert_revoked(&j.sib, now_secs()), "revoked by principal state, no certRevoked marker");
        let _ = std::fs::remove_dir_all(&j.root);
    }

    /// A device with no device file at all (a member known only by its key) is
    /// still cut by the owner's removal: no records is no record to refuse it
    /// by, and the store answers.
    #[test]
    fn a_removed_key_reads_revoked_even_with_no_device_file() {
        let j = joined("removed-no-file");
        std::fs::remove_file(j.store.devices_path()).unwrap();
        remove_sibling(&j);
        assert!(j.store.device_cert_revoked(&j.sib, now_secs()), "the store cut it; there is no record either way");
        let _ = std::fs::remove_dir_all(&j.root);
    }

    #[test]
    fn a_sibling_the_owner_removed_is_refused_and_reads_revoked_with_a_valid_certificate() {
        let j = joined("removed");
        remove_sibling(&j);
        assert!(!j.store.sibling_admissible(&j.sib, now_secs()), "the store cut it; its certificate is still valid");
        assert!(j.store.device_cert_revoked(&j.sib, now_secs()));
        assert!(j.store.sibling_dial_targets(now_secs()).is_empty(), "a removed sibling is not dialed");
        let _ = std::fs::remove_dir_all(&j.root);
    }

    #[test]
    fn a_removed_sibling_leaves_the_list_the_moment_the_store_says_so() {
        let j = joined("listed");
        assert_eq!(names(&j.store), vec!["sib"]);
        remove_sibling(&j);
        // No sweep ran: the listing is a function of the store.
        assert!(names(&j.store).is_empty(), "a removed sibling is still listed: {:?}", names(&j.store));
        let _ = std::fs::remove_dir_all(&j.root);
    }

    /// Removal forgets: the Remove itself dropped the sibling's record, so
    /// the sweep finds nothing left, and the store keeps the key out.
    #[test]
    fn a_removed_sibling_stays_revoked_after_its_record_is_swept() {
        let j = joined("removed-swept");
        remove_sibling(&j);
        assert!(!j.store.devices_records().iter().any(|r| crate::recv::store::record_label(r) == Some("sib")), "the Remove forgot the record");
        assert_eq!(j.store.devices_sweep_lapsed(now_secs()), 0, "nothing left to sweep");
        assert!(names(&j.store).is_empty(), "a removed sibling must not stay listed");
        assert!(j.store.device_cert_revoked(&j.sib, now_secs()), "the store, not the record, keeps it out");
        assert!(!j.store.sibling_admissible(&j.sib, now_secs()));
        let _ = std::fs::remove_dir_all(&j.root);
    }

    #[test]
    fn a_device_with_no_access_store_admits_no_sibling_and_prunes_nothing() {
        let j = joined("nostore");
        let _ = std::fs::remove_dir_all(j.root.join("access"));
        assert!(!j.store.sibling_admissible(&j.sib, now_secs()));
        assert_eq!(j.store.devices_sweep_lapsed(now_secs()), 0, "no store is not 'removed'");
        assert_eq!(names(&j.store), vec!["sib"]);
        let _ = std::fs::remove_dir_all(&j.root);
    }

    #[test]
    fn a_roster_file_is_never_read() {
        let j = joined("rosterfile");
        remove_sibling(&j);
        std::fs::write(
            j.root.join("roster.json"),
            serde_json::to_string(&json!({
                "owner_pub": hex::encode(ring::signature::KeyPair::public_key(&j.owner).as_ref()),
                "epoch": 3, "valid_until": u64::MAX, "received_at": 0,
                "devices": [{"device_pub": hex::encode(j.sib), "petname": "sib"}],
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(!j.store.sibling_admissible(&j.sib, now_secs()), "a roster that lists a removed device admits nothing");
        let _ = std::fs::remove_dir_all(&j.root);
    }

    #[test]
    fn a_sibling_whose_certificate_expired_goes() {
        let j = joined("prune-expired");
        let now = now_secs();
        assert_eq!(j.store.devices_sweep_lapsed(now), 0);
        assert_eq!(names(&j.store), vec!["sib"]);
        assert_eq!(j.store.devices_sweep_lapsed(now + 3601), 1);
        assert!(names(&j.store).is_empty());
        let _ = std::fs::remove_dir_all(&j.root);
    }

    #[test]
    fn paired_and_revoked_records_are_never_pruned_as_siblings() {
        let j = joined("prune-exempt");
        remove_sibling(&j);
        let now = now_secs();
        let paired = DeviceCert::certify_with(&j.owner, [3u8; 32], now, 3600).unwrap();
        let revoked = DeviceCert::certify_with(&j.owner, [5u8; 32], now, 3600).unwrap();
        std::fs::write(
            j.store.devices_path(),
            serde_json::to_string(&json!([
                {"label": "paired", "secret": "ab".repeat(32), "deviceCert": paired.to_json()},
                {"label": "revoked", "deviceCert": revoked.to_json(), "certRevoked": true},
            ]))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(j.store.devices_sweep_lapsed(now), 0);
        assert_eq!(names(&j.store), vec!["paired", "revoked"]);
        let _ = std::fs::remove_dir_all(&j.root);
    }
}

#[cfg(test)]
mod ephemeral_records {
    //! An ephemeral device (runner invitation) exists while it is present: the
    //! owner removes its record, rather than keeping it as evidence, once its
    //! lease or offline budget ends or it departs.
    use super::super::*;
    use filament_id::DeviceCert;
    use ring::signature::KeyPair;
    use serde_json::json;

    fn owner_store(tag: &str) -> (PathBuf, DeviceStore, ring::signature::Ed25519KeyPair) {
        let root = std::env::temp_dir().join(format!(
            "fil-eph-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let store = DeviceStore::open(&root);
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let owner = ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        {
            use ring::signature::KeyPair;
            let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
            let phrase_sk = phrase.signing_key();
            let phrase_pk = phrase_sk.public_key();
            let cred = tunlion_objects::Credential {
                kind: tunlion_objects::CredKind::Phrase,
                key: phrase_pk.clone(),
                label: "recovery phrase".into(),
                held_on: None,
            };
            let obj = tunlion_objects::Object::Genesis { cred };
            let signed = tunlion_objects::Signed::sign(obj, phrase_pk.clone(), |m| phrase_sk.sign(m).to_vec());
            let mut ps = crate::access_store::PersistentAccessStore::open(&root).unwrap();
            ps.set_root(tunlion_objects::owner_fingerprint(&phrase_pk)).unwrap();
            ps.insert_signed(&signed).unwrap();
            let self_dev = OverlayKey::new(root.join(OVERLAY_KEY_FILE)).public_key_bytes().unwrap();
            let mesh_obj = tunlion_objects::Object::Mesh { window: 3600, until: None };
            ps.insert_signed(&tunlion_objects::Signed::sign(mesh_obj, phrase_pk.clone(), |m| phrase_sk.sign(m).to_vec())).unwrap();
            let enrol_obj = tunlion_objects::Object::Enrol { device: self_dev, until: None, name: None };
            ps.insert_signed(&tunlion_objects::Signed::sign(enrol_obj, phrase_pk.clone(), |m| phrase_sk.sign(m).to_vec())).unwrap();
            let pub_bytes: [u8; 32] = owner.public_key().as_ref().try_into().unwrap();
            let pk = tunlion_objects::PublicKey::ed25519(pub_bytes);
            let dev_cred = tunlion_objects::Credential {
                kind: tunlion_objects::CredKind::Device,
                key: pk,
                label: "owner-device".into(),
                held_on: Some(self_dev),
            };
            let add_obj = tunlion_objects::Object::CredAdd { cred: dev_cred };
            let add_signed = tunlion_objects::Signed::sign(add_obj, phrase_pk, |m| phrase_sk.sign(m).to_vec());
            ps.insert_signed(&add_signed).unwrap();
            ps.mark_setup_complete_and_activate(&self_dev).unwrap();
            std::fs::write(root.join("access").join("owner-device.pkcs8"), doc.as_ref()).unwrap();
        }
        (root, store, owner)
    }

    /// Enrol `name` the way the enrolment handler records a runner: delegated,
    /// access ending at `lease_end`, offline budget `max_offline`, marked
    /// ephemeral. With `ephemeral` false it is the same record for a device.
    #[allow(clippy::too_many_arguments)]
    fn enrol(
        store: &DeviceStore,
        owner: &ring::signature::Ed25519KeyPair,
        name: &str,
        key: u8,
        now: u64,
        lease_end: u64,
        max_offline: u64,
        ephemeral: bool,
    ) -> [u8; 32] {
        let device_pub = [key; 32];
        let cert = DeviceCert::certify_with(owner, device_pub, now, lease_end - now).unwrap();
        let caps = vec!["transfer".to_string(), "shell".to_string()];
        store
            .devices_upsert_atomic(
                name,
                Some(&"cd".repeat(32)),
                Some(&cert),
                Some(&caps),
                Some(0x01),
                None,
                Some((&caps, lease_end, max_offline, max_offline)),
                false,
            )
            .unwrap();
        if ephemeral {
            store.devices_mark_ephemeral(name, now).unwrap();
        }
        device_pub
    }

    fn names(store: &DeviceStore) -> Vec<String> {
        store
            .devices_records()
            .iter()
            .filter_map(|r| r["label"].as_str().map(str::to_string))
            .collect()
    }

    #[test]
    fn an_ephemeral_device_is_removed_when_its_lease_ends_and_kept_before() {
        let (root, store, owner) = owner_store("lease");
        let now = now_secs();
        enrol(&store, &owner, "worker", 7, now, now + 600, 900, true);
        // The same shape for a persistent device: lapses, but is KEPT.
        enrol(&store, &owner, "laptop", 8, now, now + 600, 900, false);
        assert_eq!(store.devices_sweep_lapsed(now + 599), 0);
        assert_eq!(names(&store), vec!["worker", "laptop"]);
        store.devices_sweep_lapsed(now + 601);
        assert_eq!(names(&store), vec!["laptop"], "the lease is over: the worker is gone");
        let laptop = store.devices_records().into_iter().next().unwrap();
        assert_eq!(laptop["principalState"].as_str(), Some(PRINCIPAL_STATE_LAPSED));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_ephemeral_device_offline_past_its_budget_is_removed() {
        let (root, store, owner) = owner_store("budget");
        let now = now_secs();
        enrol(&store, &owner, "worker", 7, now, now + 6 * 3600, 900, true);
        // Seen 10 minutes ago: inside the 15 minute budget.
        store.devices_touch_at("worker", None, None, now).unwrap();
        assert_eq!(store.devices_sweep_lapsed(now + 600), 0);
        assert_eq!(names(&store), vec!["worker"]);
        // Unseen for 15 minutes: the cancelled job is forgotten.
        store.devices_sweep_lapsed(now + 901);
        assert!(names(&store).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_departing_ephemeral_device_is_removed_and_a_persistent_one_kept() {
        let (root, store, owner) = owner_store("depart");
        let now = now_secs();
        let worker = enrol(&store, &owner, "worker", 7, now, now + 600, 900, true);
        let laptop = enrol(&store, &owner, "laptop", 8, now, now + 600, 900, false);
        assert_eq!(store.mark_lapsed_now(&worker).as_deref(), Some("worker"));
        assert_eq!(store.mark_lapsed_now(&laptop).as_deref(), Some("laptop"));
        assert_eq!(names(&store), vec!["laptop"]);
        // Removal is "stop renewing": no record, no renewal.
        assert!(store.devices_find_by_device_pub(&worker).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_revoked_ephemeral_record_is_the_owners_decision_and_stays() {
        let (root, store, owner) = owner_store("revoked");
        let now = now_secs();
        enrol(&store, &owner, "worker", 7, now, now + 600, 900, true);
        store
            .with_devices_mut(|arr| {
                arr[0]["certRevoked"] = json!(true);
                Ok(())
            })
            .unwrap();
        store.devices_sweep_lapsed(now + 601);
        assert_eq!(names(&store), vec!["worker"]);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod forget_admission_precedence {
    //! The admission side of the forget write window, against a REAL store.
    //! `forget` writes the key block before it drops the record, so an open can
    //! meet both at once. The block is FORGOTTEN even though
    //! `device_cert_revoked` folds it in and still denies the open; a kept
    //! record marked certRevoked (ordinary `devices revoke` / `demote --to cut`)
    //! stays a revocation.
    use super::super::*;
    use crate::refusal::{Code, Refusal};
    use serde_json::json;

    fn unique(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fil-forget-admit-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_forget_block_with_the_record_still_present_is_unrecognized_at_admission() {
        let root = unique("window");
        let store = DeviceStore::open(&root);
        let key = [0x5au8; 32];
        let now = now_secs();
        crate::recv::store::write_devices_json(store.root(), serde_json::to_string(&json!([
                {"label": "guest", "deviceCert": {"devicePub": hex::encode(key)}, "caps": []},
            ]))
            .unwrap(),
        )
        .unwrap();
        let revocations = RevocationStore::open(&root);
        std::fs::write(
            revocations.path(),
            serde_json::to_string(&json!([
                {"devicePub": hex::encode(key), "certExpires": now + 3600, "revokedAt": now, "label": "guest"},
            ]))
            .unwrap(),
        )
        .unwrap();

        let forgotten = revocations.device_key_revoked(&key, now);
        let revoked = store.device_cert_revoked(&key, now_secs());
        assert!(forgotten, "the block names the key");
        assert!(
            revoked,
            "the record is still present and the block folds in, so the open is still denied"
        );

        // A device revoked in place: the record stays, marked
        // certRevoked, and no block is written. That is still a revocation.
        std::fs::remove_file(revocations.path()).unwrap();
        crate::recv::store::write_devices_json(store.root(), serde_json::to_string(&json!([
                {
                    "label": "guest",
                    "deviceCert": {"devicePub": hex::encode(key)},
                    "certRevoked": true,
                    "caps": [],
                },
            ]))
            .unwrap(),
        )
        .unwrap();
        let forgotten = revocations.device_key_revoked(&key, now);
        let revoked = store.device_cert_revoked(&key, now_secs());
        assert!(!forgotten, "no block was written");
        assert!(revoked, "the kept record is marked revoked");
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod remembered_store_tests {
    use super::super::*;

    #[test]
    fn a_repeated_remember_secret_is_idempotent_but_a_new_secret_is_a_new_record() {
        let root = std::env::temp_dir().join(format!(
            "fil-remember-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let store = DeviceStore::open(&root);
        let one = "a".repeat(64);
        let two = "b".repeat(64);
        let first = store.devices_store_remembered("boxa", &one).unwrap();
        let repeated = store.devices_store_remembered("boxa", &one).unwrap();
        assert_eq!(first, repeated, "a retried pair-keep must not mint a suffix");
        assert_eq!(
            store
                .devices_records()
                .iter()
                .filter(|d| d["secret"].as_str() == Some(one.as_str()))
                .count(),
            1
        );
        let other = store.devices_store_remembered("boxa", &two).unwrap();
        assert_ne!(
            first, other,
            "a different secret is a different device and still gets its own record"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod invitation_store_tests {
    use super::super::*;

    struct TestRoot(PathBuf);
    impl TestRoot {
        fn new() -> Self {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "invitation-store-{}-{nonce}",
                std::process::id()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn armed(key: &str, name: &str, expires: u64) -> ArmedInvitation {
        ArmedInvitation {
            key_id: key.repeat(32),
            expires,
            name: Some(name.into()),
            kind: Some("device".into()),
            allow: Some(vec!["transfer".into(), "mount".into()]),
            reuse: Some(json!(20)),
            created: Some(10),
        }
    }

    #[test]
    fn arm_list_disarm_and_expiry_share_one_locked_store() {
        let root = TestRoot::new();
        let store = ArmedStore::open(root.0.clone());
        let now = cap_now_secs();
        store
            .arm_invitation(armed("aa", "beta", now + 1_000), now)
            .unwrap();
        store
            .arm_invitation(armed("bb", "old", now.saturating_sub(50)), now)
            .unwrap();
        let listed = store.armed_invitations(now).unwrap();
        assert_eq!(listed.len(), 1, "expired entries are not listed");
        assert_eq!(listed[0].label(), "beta");
        assert_eq!(store.invitee_name(&"aa".repeat(32)).as_deref(), Some("beta"));
        assert!(store.is_armed());

        // Re-arming one key replaces its record instead of duplicating it.
        store
            .arm_invitation(armed("aa", "beta-2", now + 1_000), now)
            .unwrap();
        let listed = store.armed_invitations(now).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].label(), "beta-2");

        store.disarm_invitation(&"aa".repeat(32)).unwrap();
        assert!(store.armed_invitations(now).unwrap().is_empty());
        assert!(!store.is_armed());
    }

    #[test]
    fn a_corrupt_armed_file_is_reported_and_not_replaced() {
        let root = TestRoot::new();
        let store = ArmedStore::open(root.0.clone());
        std::fs::write(root.0.join(ARMED_FILE), "{").unwrap();
        assert!(store.armed_invitations(100).is_err());
        assert!(store.arm_invitation(armed("aa", "beta", 1_000), 100).is_err());
        assert_eq!(std::fs::read_to_string(root.0.join(ARMED_FILE)).unwrap(), "{");
    }

    #[test]
    fn config_name_writes_keep_other_keys() {
        let root = TestRoot::new();
        let store = DeviceStore::open(root.0.clone());
        store.set_config("server", "http://127.0.0.1:1").unwrap();
        store.set_device_name("phone").unwrap();
        assert_eq!(store.device_name().as_deref(), Some("phone"));
        assert_eq!(
            store.config_value("server").as_deref(),
            Some("http://127.0.0.1:1")
        );
        assert_eq!(
            std::fs::read_to_string(root.0.join("config")).unwrap(),
            "server http://127.0.0.1:1\nname phone\n"
        );
    }


}

/// A decision made under a `ReadSnapshot` reads the store as it was when the
/// snapshot was read, and only inside `with_read_snapshot`: before and after
/// it, the disk answers.
#[test]
fn a_read_snapshot_answers_only_inside_its_scope() {
    let dir = std::env::temp_dir().join(format!("fil-store-snap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = DeviceStore::open(&dir);
    let add = |name: &str, c: &str| {
        store
            .devices_upsert_atomic(name, Some(&c.repeat(64)), None, None, None, None, None, false)
            .unwrap();
    };
    add("alpha", "a");
    let snap = std::sync::Arc::new(ReadSnapshot::read(&store.read_snapshot_paths()));
    add("bravo", "b");
    let names = || store.devices_load().into_iter().map(|(n, _)| n).collect::<Vec<_>>();
    assert_eq!(names(), vec!["alpha", "bravo"]);
    assert_eq!(with_read_snapshot(&snap, names), vec!["alpha"], "the snapshot answers inside its scope");
    assert_eq!(names(), vec!["alpha", "bravo"], "and only there");
    // A file absent when the snapshot was read stays absent inside it.
    assert!(with_read_snapshot(&snap, || store.fleet_rv()).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Concurrent first-use mints of the overlay key (engine-start identity
/// service vs a commit-time mint on a fresh dir) must converge on ONE
/// persistent key: every caller succeeds and agrees, and the file on disk
/// is that key. Before the mint serialized on create-if-absent, same-process
/// writers shared one temp path and the loser's rename failed (or landed
/// a different key than the winner enrolled).
#[test]
fn concurrent_overlay_mints_converge_on_one_persistent_key() {
    for round in 0..5 {
        let root = std::env::temp_dir().join(format!(
            "fil-overlay-mint-{}-{round}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join(OVERLAY_KEY_FILE);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    OverlayKey::new(path).public_key_bytes()
                })
            })
            .collect();
        let keys: Vec<_> = workers
            .into_iter()
            .map(|w| w.join().unwrap().expect("every concurrent mint succeeds"))
            .collect();
        assert!(
            keys.iter().all(|k| *k == keys[0]),
            "round {round}: all minters agree on one key"
        );
        let persisted = OverlayKey::new(&path).public_key_bytes().unwrap();
        assert_eq!(persisted, keys[0], "round {round}: enrolled key is the persisted key");
        let _ = std::fs::remove_dir_all(&root);
    }
}

mod pairing_by_key {
    use super::*;

    fn paired(store: &DeviceStore, name: &str, key: u8, secret: &str) -> [u8; 32] {
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let device_pub = [key; 32];
        let cert = DeviceCert::certify_with(&owner, device_pub, 1_000, 10_000).unwrap();
        store
            .devices_upsert_atomic(name, Some(secret), Some(&cert), Some(&["transfer".to_string()]), Some(0x01), None, None, false)
            .unwrap();
        device_pub
    }

    /// A pairing is found by the peer's device key and carries the secret, so
    /// a device whose name changes is still the same pairing.
    #[test]
    fn a_pairing_is_found_by_the_device_key_not_by_its_label() {
        let dir = std::env::temp_dir().join(format!("fil-pk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = DeviceStore::open(&dir);
        let key = paired(&store, "laptop", 0x11, &"ab".repeat(32));
        let p = store.pairing_for_key(&key).expect("the key finds its pairing");
        assert_eq!(p.secret, "ab".repeat(32));
        assert_eq!(p.label, "laptop");
        assert!(store.pairing_for_key(&[0x22; 32]).is_none(), "another key finds nothing");
        assert_eq!(store.pairings().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pending record becomes a pairing when a ceremony proves its key, and
    /// that key may belong to one record only.
    #[test]
    fn proving_a_key_promotes_a_pending_record_once() {
        let dir = std::env::temp_dir().join(format!("fil-pk-promote-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = DeviceStore::open(&dir);
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let cert = |k: u8| DeviceCert::certify_with(&owner, [k; 32], 1_000, 10_000).unwrap();
        let (s1, s2) = ("ab".repeat(32), "cd".repeat(32));
        store.devices_store_new("page", &s1, None).unwrap();
        store.devices_store_new("other", &s2, None).unwrap();
        assert!(store.pairings().is_empty(), "no key proven yet");
        assert_eq!(store.pending_records().len(), 2);
        store.devices_set_remembered_cert("page", &s1, &cert(0x11)).unwrap();
        assert_eq!(store.pairing_for_key(&[0x11; 32]).map(|p| p.label), Some("page".to_string()));
        assert_eq!(store.pending_records(), vec![("other".to_string(), s2.clone())]);
        // The same key may not become a second record's key.
        assert!(
            store.devices_set_remembered_cert("other", &s2, &cert(0x11)).is_err(),
            "one key, one pairing"
        );
        assert!(store.pairing_for_key(&[0x11; 32]).is_some_and(|p| p.label == "page"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Binding happens once. A second key that knows the pair secret cannot take
    /// a record that is already bound; the first key keeps it.
    #[test]
    fn a_bound_pairing_is_not_rebound_by_another_key_that_knows_the_secret() {
        let dir = std::env::temp_dir().join(format!("fil-pk-rebind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = DeviceStore::open(&dir);
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let cert = |k: u8| DeviceCert::certify_with(&owner, [k; 32], 1_000, 10_000).unwrap();
        let secret = "ab".repeat(32);
        store.devices_store_new("page", &secret, None).unwrap();
        store.devices_set_remembered_cert("page", &secret, &cert(0x11)).unwrap();
        assert!(store.devices_set_remembered_cert("page", &secret, &cert(0x22)).is_err(), "another key knows the secret");
        assert_eq!(store.pairing_for_key(&[0x11; 32]).map(|p| p.label), Some("page".to_string()));
        assert!(store.pairing_for_key(&[0x22; 32]).is_none(), "the second key holds nothing");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn pending_json(name: &str, secret: &str, since: u64) -> serde_json::Value {
        json!({"label": name, "secret": secret, "pendingSince": since})
    }

    /// A pending record lives for the pairing ceremony's one lifetime. Past it,
    /// the sweep removes it and a key cannot bind to it; a bound record is not
    /// touched, and a record newer than the lifetime is kept.
    #[test]
    fn a_pending_record_expires_with_its_ceremony_and_cannot_bind() {
        let dir = std::env::temp_dir().join(format!("fil-pk-expire-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = DeviceStore::open(&dir);
        let now = 5_000_000u64;
        let (old, fresh, bound) = ("ab".repeat(32), "cd".repeat(32), "ef".repeat(32));
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let cert = |k: u8| DeviceCert::certify_with(&owner, [k; 32], 1_000, 10_000_000).unwrap();
        write_devices_json(
            &dir,
            serde_json::to_string(&json!([
                pending_json("old", &old, now - PAIR_CEREMONY_SECS - 1),
                pending_json("fresh", &fresh, now - 5),
                {"label": "bound", "secret": bound, "deviceCert": cert(0x33).to_json(), "pendingSince": 1},
            ]))
            .unwrap(),
        )
        .unwrap();
        assert!(
            store.devices_set_remembered_cert("old", &old, &cert(0x11)).is_err(),
            "an expired ceremony binds nothing"
        );
        assert_eq!(store.devices_sweep_lapsed(now), 1, "one expired pending record");
        let names: Vec<String> = store.devices_load().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec!["fresh".to_string(), "bound".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A record with no proven device key (a browser pairing, or a secret
    /// written before its certificate) is not a pairing yet: it is not listed
    /// and no key finds it.
    #[test]
    fn a_record_without_a_proven_key_is_not_visible_as_a_pairing() {
        let dir = std::env::temp_dir().join(format!("fil-pk-nokey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = DeviceStore::open(&dir);
        store
            .devices_upsert_atomic("page", Some(&"cd".repeat(32)), None, Some(&["transfer".to_string()]), None, None, None, false)
            .unwrap();
        assert!(store.pairings().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

mod store_format {
    use super::*;

    fn old_store(dir: &std::path::Path) {
        std::fs::create_dir_all(dir).unwrap();
        // Written by hand, without the marker a current store carries.
        std::fs::write(
            dir.join(DEVICES_FILE),
            serde_json::json!([{"label": "laptop", "secret": "ab".repeat(32), "caps": ["transfer"]}]).to_string(),
        )
        .unwrap();
    }

    /// A `devices.json` written before pairings were keyed by device key is
    /// not read: no record of it is visible, and the refusal is one sentence
    /// that names `tunlion add`.
    #[test]
    fn an_old_store_is_refused_in_one_sentence_naming_tunlion_add() {
        let dir = std::env::temp_dir().join(format!("fil-fmt-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        old_store(&dir);
        let store = DeviceStore::open(&dir);
        let why = store.format_refusal().expect("an old store is refused");
        assert!(why.contains("tunlion add"), "{why}");
        assert_eq!(why.matches('.').count(), 1, "one sentence: {why}");
        assert!(store.devices_records().is_empty(), "no reader for the old shape");
        assert!(store.pairings().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pairing again starts a new store. The old file is moved aside, not
    /// deleted, and the new record is the only one visible.
    #[test]
    fn pairing_again_starts_a_new_store_and_keeps_the_old_file_aside() {
        let dir = std::env::temp_dir().join(format!("fil-fmt-again-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        old_store(&dir);
        let store = DeviceStore::open(&dir);
        store
            .devices_upsert_atomic("new", Some(&"cd".repeat(32)), None, Some(&["transfer".to_string()]), None, None, None, false)
            .unwrap();
        assert!(store.format_refusal().is_none());
        assert_eq!(store.devices_load(), vec![("new".to_string(), "cd".repeat(32))]);
        assert!(dir.join(OLD_FORMAT_ASIDE).exists(), "the old store is kept aside");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_fresh_or_current_store_is_not_refused() {
        let dir = std::env::temp_dir().join(format!("fil-fmt-new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = DeviceStore::open(&dir);
        assert!(store.format_refusal().is_none(), "no file, nothing to refuse");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The pairings are one shared snapshot until a write changes the records: the
/// second ask is the same one, and a write is seen by the next.
#[test]
fn the_pairings_snapshot_is_shared_until_a_write_changes_the_records() {
    let dir = std::env::temp_dir().join(format!("fil-st-pairings-{}-{}", std::process::id(), line!()));
    let _ = std::fs::remove_dir_all(&dir);
    crate::recv::store::write_devices_json(&dir, b"[]").unwrap();
    let store = DeviceStore::open(&dir);
    let first = store.pairings_shared();
    let second = store.pairings_shared();
    assert!(Arc::ptr_eq(&first, &second), "no write between: the same snapshot");
    assert!(first.is_empty());

    let key = "ab".repeat(32);
    crate::recv::store::write_devices_json(
        &dir,
        format!(r#"[{{"label":"laptop","secret":"pair-secret","deviceKey":"{key}"}}]"#),
    )
    .unwrap();
    let third = store.pairings_shared();
    assert!(!Arc::ptr_eq(&first, &third), "a write: a fresh read");
    assert_eq!(third.len(), 1);
    assert_eq!(third[0].secret, "pair-secret");
}

/// One key, one relationship, from the pairing side: a device the owner has
/// already enrolled is reached as a member, so a pairing bound to its key is
/// not kept. The remember ceremony says so in one sentence; any other write
/// that binds the key leaves no pairing.
mod enrolled_keys_are_not_paired {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use tunlion_objects::{Object, Signed};

    /// This device's own key in the fixture mesh.
    const ME: [u8; 32] = [0x30; 32];

    fn kp() -> Ed25519KeyPair {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    /// A store whose mesh already enrols `member`; returns its dir.
    fn mesh_enrolling(member: [u8; 32]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fil-st-enrolled-{}-{}", std::process::id(), member[0]));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let mut ps = crate::access_store::PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        let cred = tunlion_objects::Credential {
            kind: tunlion_objects::CredKind::Phrase,
            key: pk.clone(),
            label: "phrase".into(),
            held_on: None,
        };
        for o in [
            Object::Genesis { cred },
            Object::Mesh { window: 86_400, until: None },
            Object::Enrol { device: member, until: None, name: Some("member".into()) },
            Object::Enrol { device: ME, until: None, name: Some("this device".into()) },
        ] {
            ps.insert_signed(&Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec())).unwrap();
        }
        ps.mark_setup_complete_and_activate(&ME).unwrap();
        // This device is ME, an enrolled member: only a member retires a pairing.
        DeviceStore::open(&dir)
            .write_local_device_cert_record(&serde_json::json!({"name": "me", "cert": cert_for(ME).to_json()}))
            .unwrap();
        dir
    }

    fn cert_for(device: [u8; 32]) -> DeviceCert {
        DeviceCert::certify_with(&kp(), device, now_secs(), 3_600).unwrap()
    }

    #[test]
    fn a_remember_for_an_enrolled_key_is_refused_with_one_sentence() {
        let member = [0x31u8; 32];
        let dir = mesh_enrolling(member);
        let store = DeviceStore::open(&dir);
        let name = store.devices_store("laptop", "secret-laptop").unwrap();
        let err = store.devices_set_remembered_cert(&name, "secret-laptop", &cert_for(member)).unwrap_err().to_string();
        assert!(err.contains("already a member of your mesh"), "{err}");
        assert!(!err.contains('\n'), "one sentence: {err}");
        assert!(store.pairing_for_key(&member).is_none(), "no pairing is written for a member");
    }

    #[test]
    fn any_other_write_that_binds_an_enrolled_key_leaves_no_pairing() {
        let member = [0x32u8; 32];
        let other = [0x33u8; 32];
        let dir = mesh_enrolling(member);
        let store = DeviceStore::open(&dir);
        store
            .devices_upsert_atomic("laptop", Some("secret-laptop"), Some(&cert_for(member)), None, None, None, None, false)
            .unwrap();
        store
            .devices_upsert_atomic("phone", Some("secret-phone"), Some(&cert_for(other)), None, None, None, None, false)
            .unwrap();
        assert!(store.pairing_for_key(&member).is_none(), "the enrolled key keeps no pairing");
        assert!(store.pairing_for_key(&other).is_some(), "a device the mesh does not enrol is paired as before");
    }
}

/// One read per change: the device records are read from disk once while
/// the file is unchanged, however often they are asked for, and a write (a
/// rename, as every writer makes) is read at the next ask. The daemon asked
/// for them about 110 times a second at rest and opened the file each time.
#[test]
fn device_records_are_read_once_per_change() {
    let dir = std::env::temp_dir().join(format!("fil-state-once-{}-{}", std::process::id(), line!()));
    let _ = std::fs::remove_dir_all(&dir);
    write_devices_json(&dir, r#"[{"label":"a","secret":"s-a"}]"#).unwrap();
    let store = DeviceStore::open(&dir);
    assert_eq!(store.devices_records().len(), 1);
    let reads = state_reads_in_thread();
    for _ in 0..100 {
        assert_eq!(store.devices_records().len(), 1);
        assert!(store.format_refusal().is_none());
        let _ = store.pending_records();
        let _ = store.devices_snapshot().unwrap();
    }
    assert_eq!(state_reads_in_thread() - reads, 0, "unchanged device records were read again");
    // This process's own write is handed to the reader: nothing is read back.
    store
        .with_devices_mut(|arr| {
            arr.push(json!({"label": "b", "secret": "s-b"}));
            Ok(())
        })
        .unwrap();
    assert_eq!(store.devices_records().len(), 2, "a write is seen by the next read");
    assert_eq!(state_reads_in_thread() - reads, 0, "this process's own write was read back");
    // Another process's write (a rename this process did not make) is read once.
    write_devices_json(&dir, r#"[{"label":"a","secret":"s-a"},{"label":"b","secret":"s-b"},{"label":"c","secret":"s-c"}]"#).unwrap();
    for _ in 0..20 {
        assert_eq!(store.devices_records().len(), 3, "another writer's change is seen");
    }
    assert_eq!(state_reads_in_thread() - reads, 2, "one read of the records and one of the format marker, for the one change");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The liveness stamp is soft state: a device seen every few seconds does not
/// rewrite (and fsync) devices.json every few seconds. A stamp moves on disk
/// at most once per `LIVENESS_PERSIST_SECS`; an address change is written at
/// once.
#[cfg(unix)]
#[test]
fn a_liveness_touch_rewrites_the_records_at_most_once_per_period() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = std::env::temp_dir().join(format!("fil-touch-{}-{}", std::process::id(), line!()));
    let _ = std::fs::remove_dir_all(&dir);
    write_devices_json(&dir, r#"[{"label":"a","secret":"s-a"}]"#).unwrap();
    let store = DeviceStore::open(&dir);
    let ino = || std::fs::metadata(dir.join(DEVICES_FILE)).unwrap().ino();
    let t0 = 1_800_000_000u64;
    store.devices_touch_at("a", None, None, t0).unwrap();
    let first = ino();
    for beat in 1..=5u64 {
        store.devices_touch_at("a", None, None, t0 + beat * 5).unwrap();
    }
    assert_eq!(ino(), first, "a beat within the period rewrote the records");
    store.devices_touch_at("a", None, None, t0 + 40).unwrap();
    assert_ne!(ino(), first, "a stamp older than the period is written");
    let now_ino = ino();
    store.devices_touch_at("a", Some("fd00::1".parse().unwrap()), None, t0 + 41).unwrap();
    assert_ne!(ino(), now_ino, "an address change is written at once");
    // A device with an offline budget is judged on its stamp: every beat.
    write_devices_json(&dir, r#"[{"label":"r","secret":"s-r","principalMaxOffline":10}]"#).unwrap();
    store.devices_touch_at("r", None, None, t0).unwrap();
    store.devices_touch_at("r", None, None, t0 + 5).unwrap();
    let r = store.devices_records().into_iter().find(|d| record_label(d) == Some("r")).unwrap();
    assert_eq!(record_facts(&r).last_seen, t0 + 5, "a budgeted device's stamp moves with every beat");
    let _ = std::fs::remove_dir_all(&dir);
}
