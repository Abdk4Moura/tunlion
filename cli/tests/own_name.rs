//! A device has one name for itself, wherever it is asked for
//! (`device_name::this_device`): the owner-signed name once the owner named
//! it, else `TUNLION_NAME`, else `set name`, else the host's.
//!
//! `setup` enrols this device under the name it is given, signed by the owner,
//! so from then on the name is the owner's: `set name` is the signed rename of
//! this device (fix/device-rename, "set name on one of the owner's devices is
//! the signed rename of this device"). It runs on the owner's signing device
//! and, without a terminal, queues for `pending confirm`.

use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_tunlion");

fn run(dir: &Path, env: &[(&str, &str)], args: &[&str]) -> (bool, String) {
    let (code, out) = run_in(dir, env, args, &[]);
    (code == Some(0), out)
}

/// `run` with `stdin` piped in; the exit code, not just success.
fn run_in(dir: &Path, env: &[(&str, &str)], args: &[&str], stdin: &[u8]) -> (Option<i32>, String) {
    use std::io::Write;
    let mut cmd = Command::new(BIN);
    cmd.env("TUNLION_CONFIG_DIR", dir)
        .env_remove("TUNLION_NAME")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("run tunlion");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().expect("run tunlion");
    (out.status.code(), String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr))
}

fn phrase_file(dir: &Path) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{}.phrase.txt", dir.display()))
}

/// A set-up device named `name` by the owner; `primary` also keeps an owner
/// key here (`--primary-device`), which makes it the owner's signing device.
fn made_device(label: &str, name: &str, primary: bool) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tunlion-own-name-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let phrase = phrase_file(&dir);
    let _ = std::fs::remove_file(&phrase);
    let mut args = vec!["setup", "--name", name, "--posture", "files", "--phrase-out", phrase.to_str().unwrap(), "--yes"];
    if primary {
        args.push("--primary-device");
    }
    let (ok, out) = run(&dir, &[], &args);
    assert!(ok, "setup: {out}");
    dir
}

/// `setup --name` is the owner naming this device (a signed Enrol), and
/// TUNLION_NAME names a device only until the owner has named it: `addr`
/// says the signed name, whatever the environment proposes. (Before the
/// owner names it, TUNLION_NAME wins over the setting and the host:
/// `tests::an_unnamed_mesh_device_takes_tunlion_name_over_its_setting`.)
#[test]
fn addr_names_an_owner_named_device_by_its_signed_name_not_tunlion_name() {
    let dir = made_device("env", "first-name", false);
    let (ok, out) = run(&dir, &[("TUNLION_NAME", "studio-mac")], &["addr", "--json"]);
    assert!(ok, "addr: {out}");
    assert!(out.contains("\"name\":\"first-name\"") || out.contains("\"name\": \"first-name\""), "{out}");
    assert!(!out.contains("studio-mac"), "TUNLION_NAME renamed an owner-named device: {out}");
}

#[test]
fn addr_names_this_device_by_its_set_name() {
    let dir = made_device("set", "first-name", true);
    // No terminal here: the rename queues (exit 17) for the owner's confirm.
    let (code, out) = run_in(&dir, &[], &["set", "name", "box-seven"], &[]);
    assert_eq!(code, Some(17), "set name queues the signed rename: {out}");
    let words = std::fs::read(phrase_file(&dir)).unwrap();
    let (code, out) = run_in(&dir, &[], &["pending", "confirm", "--phrase-file", "-", "--yes", "--json"], &words);
    assert_eq!(code, Some(0), "pending confirm: {out}");
    let (ok, out) = run(&dir, &[], &["addr", "--json"]);
    assert!(ok, "addr: {out}");
    assert!(out.contains("box-seven"), "{out}");
}
