//! `owner list --json` says whether this device holds an owner key it can
//! sign with now (`owner_key_here`): the desktop shows Fleet and join keys
//! by that field alone. A device set up as the owner's holds its device key;
//! with that key file gone, the credential still names this device, but
//! nothing here can sign, and the field says so.

use serde_json::Value;
use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_tunlion");

fn run(dir: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(BIN).env("TUNLION_CONFIG_DIR", dir).env_remove("TUNLION_NAME").args(args).output().expect("run tunlion");
    (out.status.success(), String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr))
}

fn owner_list(dir: &Path) -> Value {
    let (ok, out) = run(dir, &["owner", "list", "--json"]);
    assert!(ok, "owner list: {out}");
    serde_json::from_str(out.trim()).unwrap_or_else(|e| panic!("owner list --json: {e}: {out}"))
}

fn set_up(label: &str, extra: &[&str]) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tunlion-owner-key-here-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let phrase = format!("{}.phrase.txt", dir.display());
    let mut args = vec!["setup", "--name", label, "--posture", "files", "--phrase-out", phrase.as_str(), "--yes"];
    args.extend_from_slice(extra);
    let (ok, out) = run(&dir, &args);
    assert!(ok, "setup: {out}");
    let _ = std::fs::remove_file(&phrase);
    dir
}

#[test]
fn owner_list_says_whether_an_owner_key_here_signs() {
    // The phrase only: nothing here signs.
    let dir = set_up("phrase", &[]);
    let v = owner_list(&dir);
    assert_eq!(v["owner_key_here"], false, "only the phrase: {v}");
    let _ = std::fs::remove_dir_all(&dir);

    // A primary device: its owner key file signs here.
    let dir = set_up("primary", &["--primary-device"]);
    let v = owner_list(&dir);
    let device_here = v["credentials"].as_array().unwrap().iter().any(|c| c["kind"] == "device" && c["here"] == true && c["live"] == true);
    assert!(device_here, "setup made this device's owner key: {v}");
    assert_eq!(v["owner_key_here"], true, "the device key here signs: {v}");

    // The key file gone: the credential is still this device's, but no key
    // here can sign.
    std::fs::remove_file(dir.join("access").join("owner-device.pkcs8")).unwrap();
    let v = owner_list(&dir);
    assert_eq!(v["owner_key_here"], false, "no key file here: {v}");
    let _ = std::fs::remove_dir_all(&dir);
}
