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
