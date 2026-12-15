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

    // Supervised start (launchd / systemd style): no --detach, no TUNLION_READY_FD.
    let mut child = Command::new(env!("CARGO_BIN_EXE_tunlion"))
        .env("TUNLION_CONFIG_DIR", &cfg)
        .env("HOME", &home)
        .env("TUNLION_NONINTERACTIVE", "1")
        .env_remove("TUNLION_READY_FD")
        .args(["up", "--userspace", "--server", "http://127.0.0.1:1"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn supervised up");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut serving = false;
    let mut last_stdout = String::new();
    while std::time::Instant::now() < deadline {
        if let Ok(Some(st)) = child.try_wait() {
            panic!("supervised up exited early with {st}");
        }
        let out = Command::new(env!("CARGO_BIN_EXE_tunlion"))
            .env("TUNLION_CONFIG_DIR", &cfg)
            .env("HOME", &home)
            .env("TUNLION_NONINTERACTIVE", "1")
            .args(["status", "--json"])
            .output()
            .expect("run status --json");
        last_stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.code() == Some(0) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(last_stdout.trim()) {
                if v["health"] == "serving" && v["ok"] == true && v["responding"] == true {
                    serving = true;
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    let _ = Command::new(env!("CARGO_BIN_EXE_tunlion"))
        .env("TUNLION_CONFIG_DIR", &cfg)
        .env("HOME", &home)
        .env("TUNLION_NONINTERACTIVE", "1")
        .args(["down", "--yes"])
        .output();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(serving, "supervised up never reached health == serving: {last_stdout}");
}
