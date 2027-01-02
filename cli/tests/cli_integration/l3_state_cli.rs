//! CLI-level honesty for the L3 state.
//!
//! `expose` used to write expose.json and print success with no endpoint at all,
//! while `addr` printed a key-derived address as if it were routable. These use
//! the real binary in a hermetic config dir: no daemon, no TUN, no network.

use std::process::Command;

fn temp_config(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunlion-l3-cli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tunlion"))
        .args(args)
        .env("TUNLION_CONFIG_DIR", dir)
        // Never let a developer's real daemon/config answer.
        .env("TUNLION_NO_WARM_REUSE", "1")
        .output()
        .expect("run tunlion")
}

/// Make `dir` a device with an access store (`tunlion setup`), its phrase
/// written outside it.
fn set_up(dir: &std::path::Path) {
    let phrase = temp_config("phrase");
    let out = run(
        dir,
        &["setup", "--posture", "files", "--primary-device", "--name", "t", "--phrase-out", phrase.join("p.txt").to_str().unwrap(), "--yes"],
    );
    assert!(out.status.success(), "setup: {}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&phrase);
}

/// A share lives in the access store: with none, `expose` refuses, says to
/// run setup, and saves nothing for anything to read later.
#[test]
fn expose_without_an_access_store_is_refused_and_saves_nothing() {
    let dir = temp_config("expose-nostore");
    let out = run(&dir, &["expose", "9110", "--peer", &"07".repeat(32)]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(stderr.contains("tunlion setup"), "{stderr}");
    assert!(!stdout.contains("Publishing"), "nothing is said to be published: {stdout}");
    assert!(!dir.join("expose.json").exists(), "nothing may be saved");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn expose_without_an_endpoint_fails_nonzero_and_says_it_is_not_bound() {
    let dir = temp_config("expose");
    set_up(&dir);
    let out = run(&dir, &["expose", "9110", "--peer", &"07".repeat(32)]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let both = format!("{stdout}\n{stderr}");
    assert!(
        !out.status.success(),
        "expose must not report success with no live endpoint; stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("NOT bound") || stderr.contains("not bound"),
        "the failure must say the port is not bound on STDERR: {stderr}"
    );
    // It may save the request for a later daemon, but it must not claim a bind.
    assert!(
        !stdout.contains("[bound on the overlay"),
        "must never print a bound success line: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Without a terminal, `expose <port>` with no `--peer` refuses (exit 2),
/// publishes nothing, and prints prose plus a command that works.
#[test]
fn expose_without_peer_in_a_pipe_is_refused_with_a_working_command() {
    let dir = temp_config("expose-nopeer");
    let out = run(&dir, &["expose", "4096"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "usage refusal; stderr={stderr}");
    assert!(
        stderr.contains("Nothing was published. Say who can reach it:  tunlion expose 4096 --peer <device>"),
        "{stderr}"
    );
    assert!(!dir.join("expose.json").exists(), "nothing may be saved");
    // The keywords are accepted, and `--list` says who can reach each port;
    // a port saved by the old default is flagged with the narrowing command.
    std::fs::write(
        dir.join("expose.json"),
        r#"[{"port":4096,"target":"127.0.0.1:4096"},{"port":5000,"target":"127.0.0.1:5000","peers":["ana-phone"]},{"port":6000,"target":"127.0.0.1:6000","peers":["mine","ana-phone"]}]"#,
    )
    .unwrap();
    let list = run(&dir, &["expose", "--list"]);
    let text = String::from_utf8_lossy(&list.stdout).to_string() + &String::from_utf8_lossy(&list.stderr);
    assert!(list.status.success(), "{text}");
    assert!(text.contains("(reachable by mine)"), "a port saved with no peers is mine: {text}");
    assert!(text.contains("(reachable by ana-phone)"), "{text}");
    assert!(text.contains("(reachable by mine, ana-phone)"), "{text}");
    assert!(!text.contains("everyone"), "no port is said to be reachable by everyone: {text}");
    assert!(!text.contains('\u{2014}'), "no em dash: {text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn addr_json_reports_l3_down_and_identity_only() {
    let dir = temp_config("addr");
    // A directory with no key has no address: a look says so (exit 9) and
    // makes nothing.
    let none = run(&dir, &["addr", "--json"]);
    assert_eq!(none.status.code(), Some(9), "{none:?}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "a look made something");
    let phrase = format!("{}.phrase.txt", dir.display());
    let setup = run(&dir, &["setup", "--posture", "files", "--primary-device", "--name", "addr-test", "--phrase-out", &phrase, "--yes"]);
    assert!(setup.status.success(), "{setup:?}");
    let _ = std::fs::remove_file(&phrase);
    let out = run(&dir, &["addr", "--json"]);
    assert!(
        out.status.success(),
        "addr is a read and stays exit 0: {:?}",
        out
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(text.trim()).expect("addr --json object");
    assert_eq!(v["verb"], "addr");
    assert!(
        v["overlayV6"]
            .as_str()
            .is_some_and(|a| a.starts_with("fdf1:1af7:c30d:"))
    );
    assert_eq!(
        v["l3"]["state"], "down",
        "no daemon is a live endpoint: {v}"
    );
    assert_eq!(v["l3"]["mode"], "none");
    assert!(
        v["l3"]["reason"].as_str().is_some_and(|r| !r.is_empty()),
        "a down state must carry a reason: {v}"
    );

    // The human form says the address is identity-only, so a person reading it
    // is not misled either.
    let human = run(&dir, &["addr"]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&human.stdout),
        String::from_utf8_lossy(&human.stderr)
    );
    assert!(human.status.success());
    assert!(
        text.contains("identity-only"),
        "text addr must mark the no-endpoint case: {text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
