//! `freeze`, `unfreeze` and `remove` with nobody at the prompt name a device
//! by its full key or a local name, never a key prefix: the store's content
//! decides which keys a prefix reaches. Runs the real binary on an isolated
//! store, so the wiring from each command to the resolver is what is tested.
use std::path::PathBuf;
use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

struct Store(PathBuf);
impl Store {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "tunlion-access-cut-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn cfg(&self) -> PathBuf {
        self.0.join("cfg")
    }
    fn run(&self, args: &[&str], stdin: &[u8]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tunlion"))
            .args(args)
            .env("TUNLION_CONFIG_DIR", self.cfg())
            .env("HOME", &self.0)
            .env("USERPROFILE", &self.0)
            .env("TUNLION_NONINTERACTIVE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        child.wait_with_output().unwrap()
    }
    fn ok(&self, args: &[&str], code: i32) -> String {
        self.ok_in(args, b"", code)
    }
    fn ok_in(&self, args: &[&str], stdin: &[u8], code: i32) -> String {
        let out = self.run(args, stdin);
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(code), "`tunlion {}`: {text}", args.join(" "));
        text
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn unattended_cut_commands_refuse_a_key_prefix() {
    let store = Store::new();
    std::fs::create_dir(store.cfg()).unwrap();
    let phrase = store.0.join("phrase.txt");
    let phrase = phrase.to_str().unwrap();
    store.ok(&["setup", "--posture", "files", "--phrase-out", phrase, "--yes", "--json"], 0);
    // Another device in the store: a `never` for it, signed with owner proof.
    let other = "ab".repeat(32);
    store.ok(&["never", &other, "shell", "--json"], 17);
    let words = std::fs::read(phrase).unwrap();
    store.ok_in(&["pending", "confirm", "--phrase-file", "-", "--yes", "--json"], &words, 0);
    let prefix = &other[..8];
    for verb in ["freeze", "unfreeze", "remove"] {
        let text = store.ok(&[verb, prefix, "--json"], 2);
        assert!(text.contains("full key"), "{verb} {prefix}: {text}");
    }
    // The full key reaches each command's own decision.
    store.ok(&["freeze", &other, "--json", "--yes"], 17);
    store.ok(&["remove", &other, "--json", "--yes"], 17);
    let text = store.ok(&["unfreeze", &other, "--json"], 2);
    assert!(text.contains("is not frozen"), "{text}");
}

/// The desktop app's form (`--json`, no `--yes`) is the owner unlock, never
/// the queue: with no Touch ID or phone here it refuses, and nothing waits
/// for a later confirmation. `--yes` keeps the scripted queue path.
#[test]
fn unattended_cut_commands_refuse_without_the_owner_unlock() {
    let store = Store::new();
    std::fs::create_dir(store.cfg()).unwrap();
    let phrase = store.0.join("phrase.txt");
    let phrase = phrase.to_str().unwrap();
    store.ok(&["setup", "--posture", "files", "--phrase-out", phrase, "--yes", "--json"], 0);
    let other = "ab".repeat(32);
    for verb in ["freeze", "remove"] {
        let text = store.ok(&[verb, "--json", "--", &other], 4);
        assert!(
            text.contains("Touch ID") && text.contains("owner key"),
            "{verb} without owner unlock: {text}"
        );
        let pending = store.ok(&["pending", "--json"], 0);
        let v: serde_json::Value = serde_json::from_str(pending.trim()).unwrap();
        assert_eq!(v["count"], 0, "{verb} queued without an owner unlock: {pending}");
    }
    store.ok(&["freeze", &other, "--json", "--yes"], 17);
    store.ok(&["remove", &other, "--json", "--yes"], 17);
}
