//! `tunlion requests --json` against the real binary, with no daemon: one line
//! on stdout and nothing else, read from the stores on disk.

use std::process::Command;

fn bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_tunlion"))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

#[test]
fn requests_json_is_one_line_from_the_stores() {
    let dir = std::env::temp_dir().join(format!("tunlion-requests-json-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let t = now();
    std::fs::write(
        dir.join("requests.json"),
        format!(
            r#"[
  {{"id": 1, "peer": "web-vps", "capability": "shell", "timestamp": {a}, "status": "pending", "granted_at": null}},
  {{"id": 2, "peer": "web-vps", "capability": "mount", "timestamp": {a}, "status": "denied", "granted_at": null}},
  {{"id": 3, "peer": "web-vps", "capability": "transfer", "timestamp": 1000, "status": "pending", "granted_at": null}}
]"#,
            a = t - 120
        ),
    )
    .unwrap();
    filament_peerloop::recv::store::write_devices_json(&dir, r#"[{"name": "web-vps", "secret": "abc123def456", "lastSeen": 1700000000, "overlayV6": "fd00::1"}]"#)
    .unwrap();

    let out = Command::new(bin())
        .env("TUNLION_CONFIG_DIR", &dir)
        .env("TUNLION_NONINTERACTIVE", "1")
        .args(["requests", "--json"])
        .output()
        .expect("run tunlion");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "exit {:?}\nstdout: {stdout}\nstderr: {}", out.status, String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "stdout must be exactly one line, got: {stdout:?}");
    let v: serde_json::Value = serde_json::from_str(lines[0]).expect("one JSON document");
    assert_eq!(v["verb"], "requests");
    assert_eq!(v["ok"], true);
    assert!(v["api_version"].as_u64().is_some());
    // Only the live pending ask: the denied one and the one past its TTL are left out.
    let asks = v["asks"].as_array().unwrap();
    assert_eq!(asks.len(), 1, "{v}");
    assert_eq!(asks[0]["id"], 1);
    assert_eq!(asks[0]["peer"], "web-vps");
    assert_eq!(asks[0]["capability"], "shell");
    // A paired device is not one of the owner's own: the headline says so,
    // and the paired device is counted under its own label.
    assert_eq!(v["devices"]["total"], 0);
    assert_eq!(v["devices"]["paired"]["total"], 1);
    // No daemon answered, so nobody can say who is online.
    assert!(v["devices"]["online"].is_null(), "{v}");
    assert!(v["devices"]["paired"]["online"].is_null(), "{v}");
    // Read-only: the store is not rewritten (the stale ask stays as stored).
    let stored = std::fs::read_to_string(dir.join("requests.json")).unwrap();
    assert!(stored.contains(r#""timestamp": 1000, "status": "pending""#), "{stored}");
    let _ = std::fs::remove_dir_all(&dir);
}
