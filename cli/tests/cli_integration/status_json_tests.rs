//! `tunlion status --json` is one line on stdout, like every other `--json`
//! answer: a script reads it with one readline, and `| head -1` is the whole
//! document. It used to be pretty-printed over many lines.

use std::process::Command;

#[test]
fn status_json_is_one_line() {
    let dir = std::env::temp_dir().join(format!("tunlion-status-json-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("cfg")).unwrap();
    std::fs::create_dir_all(dir.join("home")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tunlion"))
        .env("TUNLION_CONFIG_DIR", dir.join("cfg"))
        .env("HOME", dir.join("home"))
        .env("TUNLION_NONINTERACTIVE", "1")
        .args(["status", "--json"])
        .output()
        .expect("run tunlion");
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8(out.stdout).unwrap();
    // No daemon serves this config dir: exit 11, and still the one document.
    assert_eq!(out.status.code(), Some(11), "stdout: {stdout}");
    assert!(stdout.ends_with('\n'), "{stdout:?}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "status --json must be one line, got {} lines:\n{stdout}", lines.len());
    let v: serde_json::Value = serde_json::from_str(lines[0]).expect("the line is one JSON document");
    assert_eq!(v["verb"], "status");
    assert_eq!(v["ok"], false);
    assert_eq!(v["running"], false);
    assert_eq!(v["health"], "not_running");
}

/// The supervisor protocol is a unix datagram socket (`sdnotify` is a no-op
/// off unix), so there is no supervisor to play on Windows.
#[cfg(unix)]
#[test]
fn supervised_up_without_ready_pipe_reaches_serving() {
    let dir = std::env::temp_dir().join(format!("tunlion-supervised-up-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = dir.join("cfg");
    let home = dir.join("home");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::create_dir_all(&home).unwrap();

    let init = Command::new(env!("CARGO_BIN_EXE_tunlion"))
        .env("TUNLION_CONFIG_DIR", &cfg)
        .env("HOME", &home)
        .env("TUNLION_NONINTERACTIVE", "1")
        .args([
            "setup",
            "--name",
            "sup-test",
            "--posture",
            "files",
            "--phrase-out",
            dir.join("recovery.txt").to_str().unwrap(),
            "--yes",
        ])
        .output()
        .expect("run init");
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Supervised start (launchd / systemd style): no --detach, no
    // TUNLION_READY_FD. A supervisor learns of readiness from READY=1 on its
    // NOTIFY_SOCKET; this test is that supervisor and blocks on that datagram.
    let notify_path = dir.join("notify.sock");
    let notify = std::os::unix::net::UnixDatagram::bind(&notify_path).expect("bind NOTIFY_SOCKET");
    notify.set_read_timeout(Some(std::time::Duration::from_secs(30))).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tunlion"))
        .env("TUNLION_CONFIG_DIR", &cfg)
        .env("HOME", &home)
        .env("TUNLION_NONINTERACTIVE", "1")
        .env("NOTIFY_SOCKET", &notify_path)
        .env_remove("TUNLION_READY_FD")
        .args(["up", "--userspace", "--server", "http://127.0.0.1:1"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn supervised up");

    let mut ready = false;
    let mut buf = [0u8; 256];
    while let Ok(n) = notify.recv(&mut buf) {
        if String::from_utf8_lossy(&buf[..n]).lines().any(|l| l == "READY=1") {
            ready = true;
            break;
        }
    }
    let out = Command::new(env!("CARGO_BIN_EXE_tunlion"))
        .env("TUNLION_CONFIG_DIR", &cfg)
        .env("HOME", &home)
        .env("TUNLION_NONINTERACTIVE", "1")
        .args(["status", "--json"])
        .output()
        .expect("run status --json");
    let last_stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let serving = ready
        && out.status.code() == Some(0)
        && serde_json::from_str::<serde_json::Value>(last_stdout.trim())
            .is_ok_and(|v| v["health"] == "serving" && v["ok"] == true && v["responding"] == true);

    let _ = Command::new(env!("CARGO_BIN_EXE_tunlion"))
        .env("TUNLION_CONFIG_DIR", &cfg)
        .env("HOME", &home)
        .env("TUNLION_NONINTERACTIVE", "1")
        .args(["down", "--yes"])
        .output();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(ready, "supervised up never sent READY=1 on its NOTIFY_SOCKET");
    assert!(serving, "READY=1 came but health was not serving: {last_stdout}");
}

/// A command that only looks makes nothing. On a directory with nothing in it
/// every read verb (human and `--json`) leaves it empty: no key, no
/// certificate, no stamp. Only `setup`, `join` and the verbs that sign create
/// identity. (`doctor` is not one of them: it probes the network and keeps a
/// DNS cache.)
#[test]
fn a_look_leaves_a_fresh_directory_empty() {
    let looks: &[&[&str]] = &[
        &["status"], &["status", "--json"], &["devices"], &["devices", "--json"], &["id"], &["id", "--json"],
        &["grants"], &["grants", "--json"], &["addr"], &["addr", "--json"], &["expose", "--list"],
        &["pending"], &["pending", "--json"], &["owner"], &["history"], &["set"], &["set", "name"], &[],
    ];
    let mut wrote = Vec::new();
    for (i, args) in looks.iter().enumerate() {
        let dir = std::env::temp_dir().join(format!("tunlion-look-{}-{i}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("cfg")).unwrap();
        std::fs::create_dir_all(dir.join("home")).unwrap();
        let _ = Command::new(env!("CARGO_BIN_EXE_tunlion"))
            .env("TUNLION_CONFIG_DIR", dir.join("cfg"))
            .env("HOME", dir.join("home"))
            .env("TUNLION_NONINTERACTIVE", "1")
            .args(*args)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run tunlion");
        let left: Vec<String> =
            std::fs::read_dir(dir.join("cfg")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        if !left.is_empty() {
            wrote.push(format!("tunlion {}: left {left:?}", args.join(" ")));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert!(wrote.is_empty(), "a look wrote into a fresh directory:\n{}", wrote.join("\n"));
}
