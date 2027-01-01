// NO-SYSTEM-SSH-SCAN-BEGINS: the scan below cuts this file at this marker, so
// its own needles never match themselves.
//! tunlion never touches the system ssh setup: no write under /etc/ssh, no
//! sshd_config or TrustedUserCAKeys/principals edit, no authorized_keys line,
//! no sshd reload or restart, and no path into a user's own `~/.ssh` at all
//! (its built-in ssh server needs none: plain ssh asks once, `tunlion ssh`
//! pins in tunlion's own known_hosts). Like Tailscale, ssh is the user's own
//! business.
//!
//! The guard is a source scan over every Rust source the project ships or
//! tests with (cli/src, cli/tests, every build.rs, crates/*/src,
//! crates/*/tests, desktop/). Comments are removed with a small lexer that
//! knows string, raw-string and char literals, so a `*` or `//` inside code is
//! never mistaken for a comment. On what remains, none of the needles below may
//! appear, and no service-control command may be followed by "ssh" within a
//! short window, even across lines. The one allowed hit is reading this
//! machine's PUBLIC host keys (`read_dir("/etc/ssh")` in sshkeys.rs), which the
//! `tunlion ssh` bootstrap hands a peer to pin; it is a read, and it is pinned
//! to that exact line.

use std::path::{Path, PathBuf};

const MARKER: &str = "NO-SYSTEM-SSH-SCAN-BEGINS";

/// Text that only appears in code that edits the system ssh setup.
const NEEDLES: [&str; 8] = [
    "authorized_keys",
    "sshd_config",
    "TrustedUserCAKeys",
    "AuthorizedPrincipals",
    "cert-authority",
    "/etc/ssh",
    // A path into a user's ssh directory: `home.join(".ssh")`, and any
    // spelled path: "~/.ssh/...", "/root/.ssh", format!("{home}/.ssh/..").
    "\".ssh",
    "/.ssh",
];

/// Commands that reload or restart sshd. A hit is one of these followed by
/// "ssh" within [`SERVICE_WINDOW`] characters, so an argv split over several
/// lines (`.args(["systemctl", "restart",` / `"ssh"])`) is still caught.
const SERVICE_CONTROL: [&str; 6] =
    ["systemctl", "launchctl", "rc-service", "pidof", "kill -HUP", "\"service\""];
const SERVICE_WINDOW: usize = 160;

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
        let name = entry.file_name();
        if path.is_dir() {
            if !matches!(name.to_str(), Some("target" | "node_modules" | ".git")) {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `src` with every comment replaced by spaces (newlines kept, so line numbers
/// hold). String, raw-string and char literals are kept as they are: a `//` or
/// `/*` inside a literal is code, and a needle inside a literal is exactly what
/// the scan looks for.
fn strip_comments(src: &str) -> String {
    let b = src.as_bytes();
    let n = b.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let blank = |out: &mut Vec<u8>, c: u8| out.push(if c == b'\n' { b'\n' } else { b' ' });
    let mut i = 0;
    while i < n {
        let c = b[i];
        if b[i..].starts_with(b"//") {
            while i < n && b[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if b[i..].starts_with(b"/*") {
            let mut depth = 0usize;
            while i < n {
                if b[i..].starts_with(b"/*") {
                    depth += 1;
                    out.extend_from_slice(b"  ");
                    i += 2;
                } else if b[i..].starts_with(b"*/") {
                    depth -= 1;
                    out.extend_from_slice(b"  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    blank(&mut out, b[i]);
                    i += 1;
                }
            }
            continue;
        }
        let ident_before = i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        if (c == b'r' || c == b'b') && !ident_before {
            // r"..", r#".."#, br".."
            let mut j = i + 1;
            if c == b'b' && j < n && b[j] == b'r' {
                j += 1;
            }
            if c == b'r' || j > i + 1 {
                let mut hashes = 0;
                while j < n && b[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < n && b[j] == b'"' {
                    let mut close = vec![b'"'];
                    close.extend(std::iter::repeat_n(b'#', hashes));
                    let end = b[j + 1..]
                        .windows(close.len())
                        .position(|w| w == close.as_slice())
                        .map(|p| j + 1 + p + close.len())
                        .unwrap_or(n);
                    out.extend_from_slice(&b[i..end]);
                    i = end;
                    continue;
                }
            }
        }
        if c == b'"' {
            let mut j = i + 1;
            while j < n && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            let end = (j + 1).min(n);
            out.extend_from_slice(&b[i..end]);
            i = end;
            continue;
        }
        if c == b'\'' {
            // A char literal ('x', '\n', '\u{..}'), never a lifetime.
            if i + 2 < n && b[i + 1] != b'\\' && b[i + 2] == b'\'' {
                out.extend_from_slice(&b[i..i + 3]);
                i += 3;
                continue;
            }
            if i + 1 < n && b[i + 1] == b'\\' {
                if let Some(p) = b[i + 2..].iter().take(12).position(|&x| x == b'\'') {
                    let end = i + 2 + p + 1;
                    out.extend_from_slice(&b[i..end]);
                    i = end;
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Every violation in `text`, as "file:line: code".
fn violations(rel: &str, text: &str) -> Vec<String> {
    let code = strip_comments(text);
    let mut found = Vec::new();
    for (n, line) in code.lines().enumerate() {
        let line = line.trim();
        if ALLOWED.iter().any(|(f, l)| *f == rel && *l == line) {
            continue;
        }
        if NEEDLES.iter().any(|needle| line.contains(needle)) {
            found.push(format!("{rel}:{}: {line}", n + 1));
        }
    }
    for cmd in SERVICE_CONTROL {
        for (at, _) in code.match_indices(cmd) {
            let mut end = (at + SERVICE_WINDOW).min(code.len());
            while !code.is_char_boundary(end) {
                end -= 1;
            }
            if code[at..end].contains("ssh") {
                let line = code[..at].matches('\n').count() + 1;
                let shown = code[at..end].split_whitespace().collect::<Vec<_>>().join(" ");
                found.push(format!("{rel}:{line}: {shown}"));
            }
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

fn sources() -> (PathBuf, Vec<PathBuf>) {
    let root = repo_root();
    let mut files = Vec::new();
    rust_files(&root.join("cli/src"), &mut files);
    rust_files(&root.join("cli/tests"), &mut files);
    rust_files(&root.join("desktop"), &mut files);
    files.push(root.join("cli/build.rs"));
    if let Ok(crates) = std::fs::read_dir(root.join("crates")) {
        for krate in crates.flatten() {
            rust_files(&krate.path().join("src"), &mut files);
            rust_files(&krate.path().join("tests"), &mut files);
            files.push(krate.path().join("build.rs"));
        }
    }
    (root, files)
}

#[test]
fn no_code_path_writes_the_system_ssh_setup() {
    let (root, files) = sources();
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
        let Ok(text) = tunlion_source_scan::read_to_string(path) else { continue };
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
        // Any path into the user's ssh directory: config, known_hosts.
        r#"let kh = home.join(".ssh").join("known_hosts");"#,
        r#"let p = "~/.ssh/config";"#,
        r#"std::fs::write("/root/.ssh/known_hosts", line)?;"#,
        r#"let p = format!("{home}/.ssh/authorized", home = h);"#,
        r#"std::fs::OpenOptions::new().append(true).open(dirs.join(".ssh/config"))"#,
        r#"std::fs::write("/etc/ssh/tunlion_ca.pub", key)?;"#,
        r#"const C: &str = "/etc/ssh/sshd_config";"#,
        r#"format!("Match User {u}\n    TrustedUserCAKeys {p}\n")"#,
        r#"command("sudo").args(["systemctl", "restart", "ssh"])"#,
        r#"command("pidof").arg("sshd")"#,
        r#"format!("cert-authority,principals=\"{user}\" {key}")"#,
        // The unit name on a later line than the command.
        "command(\"sudo\")\n    .args([\n        \"systemctl\",\n        \"reload\",\n        \"sshd\",\n    ])",
        // After a block comment and a char literal on the same line.
        r#"let star = '*'; /* note */ let p = "/etc/ssh/x";"#,
        // A raw string with a quote and comment marks inside it.
        r###"let s = r#"he said "// not a comment" /etc/ssh/y"#;"###,
        // A line that starts with `*` is code, not a comment.
        "let n = 1\n    * std::fs::write(\"/etc/ssh/z\", b\"\").map(|_| 1).unwrap_or(1);",
    ];
    for text in planted {
        assert!(!violations("cli/src/x.rs", text).is_empty(), "missed: {text}");
    }
    // A comment may describe the rule, in every comment form.
    for comment in [
        "// never writes authorized_keys",
        "/// this never edits sshd_config",
        "/* no /etc/ssh write\n * and no systemctl restart ssh */",
        "let x = 1; // systemctl restart ssh is never run",
    ] {
        assert!(violations("cli/src/x.rs", comment).is_empty(), "flagged a comment: {comment}");
    }
    // A URL is code, not a comment, and holds no needle.
    assert!(violations("cli/src/x.rs", r#"let u = "https://example.com/ssh";"#).is_empty());
    // The one pinned read stays allowed, and the same read anywhere else is not.
    assert!(violations("cli/src/sshkeys.rs", ALLOWED[0].1).is_empty());
    assert_eq!(violations("cli/src/other.rs", ALLOWED[0].1).len(), 1);
}

#[test]
fn the_scan_covers_every_rust_root() {
    let (root, files) = sources();
    for must in ["cli/src/sshkeys.rs", "cli/build.rs"] {
        assert!(files.contains(&root.join(must)), "{must} is not scanned");
    }
    for prefix in ["crates/filament-peerloop/src/", "crates/filament-peerloop/tests/", "desktop/"] {
        let hit = files.iter().any(|f| {
            f.strip_prefix(&root)
                .map(|r| r.to_string_lossy().replace('\\', "/").starts_with(prefix))
                .unwrap_or(false)
        });
        assert!(hit, "nothing under {prefix} is scanned");
    }
}

#[test]
fn the_scanner_cuts_itself_out() {
    let text = tunlion_source_scan::read_to_string(file!())
        .or_else(|_| tunlion_source_scan::read_to_string(repo_root().join(file!())))
        .expect("read the scanner's own source");
    assert!(without_scanner(&text).trim().is_empty());
    assert!(!violations("cli/src/no_system_ssh_tests.rs", &text).is_empty(), "uncut, the scanner matches itself");
}
