//! `tunlion id --json` names this device, so a program (a desktop app, a
//! script) learns what other devices call it without a second command.

use std::process::{Command, Stdio};

#[test]
fn id_json_includes_the_device_name() {
    let dir = std::env::temp_dir().join(format!("tunlion-id-json-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("cfg")).unwrap();
    std::fs::create_dir_all(dir.join("home")).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tunlion"))
            .env("TUNLION_CONFIG_DIR", dir.join("cfg"))
            .env("HOME", dir.join("home"))
            .env("TUNLION_NONINTERACTIVE", "1")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let rec = dir.join("rec.txt");
    let init = run(&["setup", "--name", "id-json-box", "--primary-device", "--posture", "files", "--phrase-out", rec.to_str().unwrap(), "--yes"]);
    assert!(init.status.success(), "init: {}", String::from_utf8_lossy(&init.stderr));
    let out = run(&["id", "--json"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "id --json: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one JSON document");
    assert_eq!(v["verb"], "id");
    assert_eq!(v["name"], "id-json-box", "{v}");
    assert_eq!(v["role"], "owner");
}
