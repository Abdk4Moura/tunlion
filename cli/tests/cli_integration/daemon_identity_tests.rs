//! #224: the daemon's identity is its executable path, not a "tunlion"
//! substring in its command line.
//!
//! The old `daemon_alive` read `/proc/<pid>/cmdline` and asked "does this
//! string contain the word tunlion". A renamed binary (or a recycled pid
//! running some other program) defeats that, so `status` lied, `down` did
//! nothing and `up` started a second daemon. The fix records the daemon's
//! executable when the pidfile is written and confirms it against the live
//! process on read. This test spawns a REAL daemon under a name with no
//! "tunlion" in it, which the old check could never recognise, and asserts an
//! unrelated live pid is rejected.

use std::io::Read;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn real_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tunlion")
}

/// A copy of the real binary under a path that deliberately contains no
/// "tunlion" substring anywhere (scratch dir AND file name). The old check
/// matched on the name, so this path is exactly the input it could not fail.
fn scratch_root() -> std::path::PathBuf {
    // No "tunlion" in any component of this path: the cmdline substring check
    // must not be able to match it by accident.
    std::env::temp_dir().join(format!("bg-{}", std::process::id()))
}

fn status_json(cfg: &std::path::Path) -> serde_json::Value {
    let out = Command::new(real_bin())
        .env("TUNLION_CONFIG_DIR", cfg)
        .args(["status", "--json"])
        .output()
        .expect("run tunlion status");
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| serde_json::Value::Null)
}

#[test]
fn daemon_is_found_by_executable_and_an_unrelated_pid_is_rejected() {
    let scratch = scratch_root();
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();

    // Copy the binary under a name with no "tunlion" substring. Use `cp` on
    // Unix so parallel test-thread `fork()` calls never inherit an open write
    // descriptor on `renamed` and trigger `ETXTBSY` on `spawn`.
    let renamed = scratch.join("bg-224");
    #[cfg(unix)]
    {
        let status = Command::new("cp")
            .arg(real_bin())
            .arg(&renamed)
            .status()
            .expect("copy renamed daemon");
        assert!(status.success(), "copy renamed daemon failed: {status}");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&renamed, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(not(unix))]
    {
        std::fs::copy(real_bin(), &renamed).unwrap();
    }

    // Hold a listener open so the daemon's signaling connect blocks instead of
    // failing fast; the daemon writes its pidfile before it ever reaches the
    // network, and the held-open socket keeps it alive long enough to observe.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hold = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let mut buf = [0u8; 8192];
            let _ = (&stream).read(&mut buf);
            // Hold the socket past the daemon's ~10s connect timeout.
            std::thread::sleep(Duration::from_secs(20));
        }
    });
    let server = format!("http://127.0.0.1:{port}");

    // Hermetic config dir: the pidfile lands here, nowhere near production.
    let cfg = scratch.join("cfg");
    std::fs::create_dir_all(&cfg).unwrap();
    // One code-paired device, so this is the receive-only daemon `up` still
    // starts without an identity. With nothing paired and no identity, `up`
    // now refuses with exit 9 (it would serve no one), before any pidfile.
    std::fs::write(
        cfg.join(filament_peerloop::recv::store::DEVICES_FILE),
        format!(r#"[{{"name":"peer","secret":"{}"}}]"#, "ab".repeat(32)),
    )
    .unwrap();

    // Spawn the real daemon under the renamed binary (retry briefly on
    // ETXTBSY if a sibling test thread just forked).
    let mut child = {
        let mut attempts = 0;
        loop {
            let mut cmd = Command::new(&renamed);
            cmd.env("TUNLION_CONFIG_DIR", &cfg)
                .arg("up")
                .arg("--server")
                .arg(&server)
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            match cmd.spawn() {
                Ok(child) => break child,
                Err(err)
                    if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 10 =>
                {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(err) => panic!("spawn renamed daemon: {err:?}"),
            }
        }
    };

    // The daemon must be FOUND: `status` reports it running under its own pid.
    let mut found = None;
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        let v = status_json(&cfg);
        if v["running"] == true {
            found = v["pid"].as_u64();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        found,
        Some(child.id() as u64),
        "a daemon running under a name with no 'tunlion' must still be found by status"
    );

    // An unrelated live pid must be REJECTED: point the pidfile at a live
    // `sleep` process while recording the daemon's executable. The executable
    // will not match, so `status` must report not running (the recycled-pid
    // case the pidfile alone cannot detect).
    let mut sleeper = Command::new("sleep")
        .arg("30")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleeper");
    //
    // `up.pid` holds the pid ALONE (so `kill $(cat up.pid)` works) and the
    // executable lives in `up.exe`. Check that format, then the legacy
    // two-line one an older daemon still running across an upgrade wrote.
    let daemon_pidfile = std::fs::read_to_string(cfg.join("up.pid")).unwrap_or_default();
    assert_eq!(
        daemon_pidfile.lines().count(),
        1,
        "up.pid must hold the pid alone, got {daemon_pidfile:?}"
    );
    std::fs::write(cfg.join("up.pid"), format!("{}\n", sleeper.id())).unwrap();
    std::fs::write(cfg.join("up.exe"), format!("{}\n", real_bin())).unwrap();
    let v = status_json(&cfg);
    assert_eq!(
        v["running"], false,
        "an unrelated live pid must not be reported as the daemon"
    );
    std::fs::write(
        cfg.join("up.pid"),
        format!("{}\n{}\n", sleeper.id(), real_bin()),
    )
    .unwrap();
    let v = status_json(&cfg);
    assert_eq!(
        v["running"], false,
        "an unrelated live pid must not be reported as the daemon (legacy pidfile)"
    );

    // Cleanup.
    let _ = child.kill();
    let _ = child.wait();
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    drop(hold);
    let _ = std::fs::remove_dir_all(&scratch);
}
