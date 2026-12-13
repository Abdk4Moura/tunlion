//! The recovery-word check on the paths a script takes, and restore's full
//! phrase check.
//!
//! `init --json` and a piped `init` are the scripted first run: neither may
//! block on the three-word check. Restore checks the whole phrase (count, word
//! list, checksum) and says which part is wrong before anything is written.

use std::process::{Command, Stdio};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunlion-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tunlion"))
}

/// Write an owner-only file, as `--words-file` requires.
fn words_file(dir: &std::path::Path, words: &str) -> std::path::PathBuf {
    let path = dir.join("words.txt");
    std::fs::write(&path, words).expect("write words file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only words file");
    }
    path
}

/// `--json` init is a scripted first run: the phrase goes to the file it asked
/// for, no check screen appears, and stdout is one JSON answer.
#[test]
fn json_init_never_asks_for_recovery_words() {
    let dir = temp_dir("init-json");
    let recovery = dir.join("recovery.txt");
    let out = bin()
        .args([
            "init",
            "--name",
            "repro",
            "--recovery-file",
            recovery.to_str().unwrap(),
            "--yes",
            "--no-background",
            "--json",
        ])
        .env("TUNLION_CONFIG_DIR", &dir)
        .env_remove("HOME")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run tunlion init --json");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "init --json failed\nstdout={stdout}\nstderr={stderr}");
    let answer: serde_json::Value = serde_json::from_str(stdout.trim()).expect("one JSON answer");
    assert_eq!(answer["ok"].as_bool(), Some(true), "{stdout}");
    assert_eq!(answer["verb"].as_str(), Some("init"), "{stdout}");
    assert!(recovery.is_file(), "the phrase is exported");
    // The check is interactive-only. Neither stream carries it.
    assert!(!stderr.contains("Check three words"), "{stderr}");
    assert!(!stderr.contains("from your paper"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A pipe with no recovery file is refused with the flags it needs, before
/// any prompt: a first run in a script must fail, not wait forever.
#[test]
fn piped_init_without_a_recovery_file_refuses_instead_of_waiting() {
    let dir = temp_dir("init-pipe");
    let out = bin()
        .args(["init", "--name", "repro", "--yes", "--no-background"])
        .env("TUNLION_CONFIG_DIR", &dir)
        .env_remove("HOME")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run tunlion init from a pipe");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a piped init must refuse without a recovery file");
    assert!(
        stderr.contains("non-interactive init needs") && stderr.contains("--recovery-file"),
        "the refusal names the missing flag:\n{stderr}"
    );
    assert!(!stderr.contains("Check three words"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Restore checks the phrase's own checksum over all twelve words, and says
/// what is wrong instead of "not a valid phrase".
#[test]
fn restore_refuses_a_phrase_whose_checksum_fails() {
    let dir = temp_dir("recover-checksum");
    // Every word is on the BIP39 list; the last one breaks the checksum.
    let path = words_file(
        &dir,
        "legal winner thank year wave sausage worth useful legal winner thank abandon",
    );
    let out = bin()
        .args(["id", "recover", "--words-file", path.to_str().unwrap()])
        .env("TUNLION_CONFIG_DIR", &dir)
        .env("HOME", &dir)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run tunlion id recover");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "a bad phrase is a usage error:\n{stderr}");
    assert!(
        stderr.contains("These words do not form a recovery phrase: one is wrong, or two are swapped."),
        "restore names the checksum:\n{stderr}"
    );
    assert!(!dir.join("identity.ed25519").exists(), "nothing was restored");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The check accepts the phrase it is meant to accept.
#[test]
fn restore_accepts_a_checksum_valid_phrase() {
    let dir = temp_dir("recover-good");
    let path = words_file(
        &dir,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    );
    let out = bin()
        .args(["id", "recover", "--words-file", path.to_str().unwrap()])
        .env("TUNLION_CONFIG_DIR", &dir)
        .env("HOME", &dir)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run tunlion id recover");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "a valid phrase restores:\n{stderr}");
    assert!(stderr.contains("identity restored"), "{stderr}");
    assert!(dir.join("identity.ed25519").exists(), "the identity is written");
    let _ = std::fs::remove_dir_all(&dir);
}
