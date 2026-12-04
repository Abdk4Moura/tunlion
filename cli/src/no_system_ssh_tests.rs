// NO-SYSTEM-SSH-SCAN-BEGINS: the scan below cuts this file at this marker, so
// its own needles never match themselves.
//! tunlion never touches the system ssh setup: no write under /etc/ssh, no
//! sshd_config or TrustedUserCAKeys/principals edit, no authorized_keys line,
//! no sshd reload or restart. Like Tailscale, ssh is the user's own business.
//!
//! The guard is a source scan over every product source (cli/src and
//! crates/*/src): outside comments, none of the needles below may appear. The
//! one allowed hit is reading this machine's PUBLIC host keys
//! (`read_dir("/etc/ssh")` in sshkeys.rs), which the `shell --ssh` bootstrap
//! hands a peer to pin; it is a read, and it is pinned to that exact line.

use std::path::{Path, PathBuf};

const MARKER: &str = "NO-SYSTEM-SSH-SCAN-BEGINS";

/// Text that only appears in code that edits the system ssh setup.
const NEEDLES: [&str; 6] = [
    "authorized_keys",
    "sshd_config",
    "TrustedUserCAKeys",
    "AuthorizedPrincipals",
    "cert-authority",
    "/etc/ssh",
];

/// Commands that reload or restart sshd. Matched together with "ssh" on the
/// same line.
const SERVICE_CONTROL: [&str; 5] = ["systemctl", "launchctl", "rc-service", "pidof", "kill -HUP"];

/// (file relative to the repo root, exact trimmed line): the reads allowed.
const ALLOWED: [(&str, &str); 1] = [(
    "cli/src/sshkeys.rs",
    r#"if let Ok(rd) = std::fs::read_dir("/etc/ssh") {"#,
)];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every violation in `text`, as "file:line: code". Comment lines are skipped:
/// prose may say what tunlion does not do.
fn violations(rel: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let code = line.trim();
        if code.starts_with("//") || code.starts_with('*') || code.starts_with("/*") {
            continue;
        }
        if ALLOWED.iter().any(|(f, l)| *f == rel && *l == code) {
            continue;
        }
        let needle = NEEDLES.iter().any(|needle| code.contains(needle));
        let service =
            code.contains("ssh") && SERVICE_CONTROL.iter().any(|cmd| code.contains(cmd));
        if needle || service {
            found.push(format!("{rel}:{}: {code}", n + 1));
        }
    }
    found
}

/// This file with everything from the marker on removed.
fn without_scanner(text: &str) -> &str {
    let cut = text.find(MARKER).expect("the scanner carries its own marker");
    // Back up to the start of the marker's line, so the line's comment prefix
    // does not survive the cut either.
    let start = text[..cut].rfind('\n').map(|i| i + 1).unwrap_or(0);
    &text[..start]
}

#[test]
fn no_code_path_writes_the_system_ssh_setup() {
    let root = repo_root();
    let mut files = Vec::new();
    rust_files(&root.join("cli/src"), &mut files);
    if let Ok(crates) = std::fs::read_dir(root.join("crates")) {
        for krate in crates.flatten() {
            rust_files(&krate.path().join("src"), &mut files);
        }
    }
    let this = Path::new(file!()).file_name().unwrap().to_string_lossy().to_string();
    let mut scanned = 0usize;
    let mut saw_allowed = false;
    let mut found = Vec::new();
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let rel = rel.trim_start_matches("./").to_string();
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        let text = if rel == format!("cli/src/{this}") { without_scanner(&text).to_string() } else { text };
        scanned += 1;
        if ALLOWED.iter().any(|(f, l)| *f == rel && text.lines().any(|x| x.trim() == *l)) {
            saw_allowed = true;
        }
        found.extend(violations(&rel, &text));
    }
    // The instrument must be present: a scan that read nothing passes vacuously.
    assert!(scanned > 200, "the scan read only {scanned} sources; it is not looking where the code is");
    assert!(saw_allowed, "the allowed host-key read was not found; the scan is not reading cli/src/sshkeys.rs");
    assert!(
        found.is_empty(),
        "no code may modify the system ssh setup (/etc/ssh, sshd_config, authorized_keys, sshd reloads). \
         Found:\n{}",
        found.join("\n")
    );
}

/// The matcher catches the shapes the removed code had, so a clean scan means
/// something.
#[test]
fn the_scan_catches_a_planted_write() {
    let planted = [
        r#"let p = home.join(".ssh/authorized_keys");"#,
        r#"std::fs::write("/etc/ssh/tunlion_ca.pub", key)?;"#,
        r#"const C: &str = "/etc/ssh/sshd_config";"#,
        r#"format!("Match User {u}\n    TrustedUserCAKeys {p}\n")"#,
        r#"command("sudo").args(["systemctl", "restart", "ssh"])"#,
        r#"command("pidof").arg("sshd")"#,
        r#"format!("cert-authority,principals=\"{user}\" {key}")"#,
    ];
    for line in planted {
        assert_eq!(violations("cli/src/x.rs", line).len(), 1, "missed: {line}");
    }
    // A comment may describe the rule, and the one pinned read stays allowed.
    assert!(violations("cli/src/x.rs", "// never writes authorized_keys").is_empty());
    assert!(violations("cli/src/sshkeys.rs", ALLOWED[0].1).is_empty());
    // The same read anywhere else is flagged.
    assert_eq!(violations("cli/src/other.rs", ALLOWED[0].1).len(), 1);
}

#[test]
fn the_scanner_cuts_itself_out() {
    let text = std::fs::read_to_string(file!())
        .or_else(|_| std::fs::read_to_string(repo_root().join(file!())))
        .expect("read the scanner's own source");
    assert!(without_scanner(&text).trim().is_empty());
    assert!(!violations("cli/src/no_system_ssh_tests.rs", &text).is_empty(), "uncut, the scanner matches itself");
}
