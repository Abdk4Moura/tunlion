//! One reader of a device record's capability ceiling.
//!
//! Eight places parsed `record["principalCeiling"]` into a list of words (the
//! CLI twice, the core three times, the engine twice, add_for), each with its
//! own idea of "delegated" and of what a missing list means. The one reader is
//! `filament_peerloop::recv::store::records::delegated_ceiling`; nothing else
//! reads the field's array. (Writers, which assign the field, are fine.)

use std::path::Path;

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if !matches!(name.as_str(), "target" | "tests" | "node_modules" | ".git") {
                walk(&p, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") && name != "tests.rs" {
            out.push(p);
        }
    }
}

#[test]
fn only_the_records_module_reads_the_ceiling_array() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let owner = "crates/filament-peerloop/src/recv/store/records.rs";
    let mut files = Vec::new();
    for d in ["cli/src", "crates"] {
        walk(&root.join(d), &mut files);
    }
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap_or(&f).to_string_lossy().to_string();
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        let code = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (n, _) in code.match_indices("[\"principalCeiling\"]") {
            let after = &code[n + 20..code.len().min(n + 60)];
            let read = after.trim_start().starts_with(".as_array()");
            if read && rel != owner {
                hits.push(format!("{rel}:{}", code[..n].matches('\n').count() + 1));
            }
        }
    }
    assert!(hits.is_empty(), "a second reader of principalCeiling; call delegated_ceiling:\n{}", hits.join("\n"));
}

/// ...and one containment test, `ceiling_covers`: "does this ceiling name the
/// capability". It was written five ways (the core compared case-insensitively,
/// the rest exactly). A line that tests a ceiling/caps list for a capability by
/// hand is the second way.
#[test]
fn only_the_records_module_tests_ceiling_containment() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let owner = "crates/filament-peerloop/src/recv/store/records.rs";
    // The files that decide a device's ceiling (an invitation's own capability
    // list, in invitation.rs and ephemeral.rs, is a different list).
    let deciders = [
        "cli/src/dispatch.rs",
        "cli/src/mount_cmd.rs",
        "cli/src/identity_state.rs",
        "crates/tunlion-core/src/devices.rs",
        "crates/filament-peerloop/src/shell/off.rs",
    ];
    let mut hits = Vec::new();
    for rel in deciders {
        let f = root.join(rel);
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        let code = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (i, line) in code.lines().enumerate() {
            let l = line.trim();
            if l.starts_with("//") || rel == owner {
                continue;
            }
            let hand = (l.contains(".iter().any(|c| c == \"") || l.contains(".iter().any(|x| x == capability)") || l.contains(".iter().any(|entry| entry.eq_ignore_ascii_case(capability))"));
            if hand {
                hits.push(format!("{rel}:{}: {l}", i + 1));
            }
        }
    }
    assert!(hits.is_empty(), "a hand-written ceiling containment; call ceiling_covers:\n{}", hits.join("\n"));
}

/// `pair_cmd::grant_vs_ceiling` asks the same containment (its other list, the
/// device's granted caps, is a different question, so the file is not scanned).
#[test]
fn grant_vs_ceiling_asks_ceiling_covers() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let text = std::fs::read_to_string(root.join("cli/src/pair_cmd.rs")).unwrap();
    let body = text.split("fn grant_vs_ceiling").nth(1).unwrap().split("\n}\n").next().unwrap();
    assert!(body.contains("ceiling_covers("), "grant_vs_ceiling tests containment by hand");
}

/// "Is this delegated device's access over": `park::delegated_expired`. The
/// parked-on-deny staleness test was a closure typed four times (servers.rs x2,
/// shell.rs, exec_server.rs).
#[test]
fn the_parked_on_deny_staleness_closure_is_written_once() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut hits = Vec::new();
    for rel in [
        "crates/filament-peerloop/src/recv/servers.rs",
        "crates/filament-peerloop/src/recv/servers/shell.rs",
        "crates/filament-peerloop/src/shell/exec_server.rs",
    ] {
        let text = std::fs::read_to_string(root.join(rel)).unwrap();
        let code = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for (i, l) in code.lines().enumerate() {
            if l.contains(".delegated_access_for(p)") {
                hits.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    assert!(hits.is_empty(), "a hand-written delegated-expiry closure; call park::delegated_expired:\n{}", hits.join("\n"));
}
