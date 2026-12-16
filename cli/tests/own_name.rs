//! A device has one name for itself, wherever it is asked for: `TUNLION_NAME`
//! and `set name` win over the host's name for `addr` (and for `join`, which
//! takes the same maker).

use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_tunlion");

fn run(dir: &Path, env: &[(&str, &str)], args: &[&str]) -> (bool, String) {
    let mut cmd = Command::new(BIN);
    cmd.env("TUNLION_CONFIG_DIR", dir).env_remove("TUNLION_NAME").args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run tunlion");
    (out.status.success(), String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr))
}

fn made_device(label: &str, name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tunlion-own-name-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let phrase = std::path::PathBuf::from(format!("{}.phrase.txt", dir.display()));
    let (ok, out) = run(
        &dir,
        &[],
        &["setup", "--name", name, "--posture", "files", "--phrase-out", phrase.to_str().unwrap(), "--yes"],
    );
    assert!(ok, "setup: {out}");
    dir
}

#[test]
fn addr_names_this_device_by_tunlion_name_not_the_host() {
    let dir = made_device("env", "first-name");
    let (ok, out) = run(&dir, &[("TUNLION_NAME", "studio-mac")], &["addr", "--json"]);
    assert!(ok, "addr: {out}");
    assert!(out.contains("\"name\":\"studio-mac\"") || out.contains("\"name\": \"studio-mac\""), "{out}");
}

#[test]
fn addr_names_this_device_by_its_set_name() {
    let dir = made_device("set", "first-name");
    let (ok, out) = run(&dir, &[], &["set", "name", "box-seven"]);
    assert!(ok, "set name: {out}");
    let (ok, out) = run(&dir, &[], &["addr", "--json"]);
    assert!(ok, "addr: {out}");
    assert!(out.contains("box-seven"), "{out}");
}
