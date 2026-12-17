//! The presence-name to device-key hint (`ResilienceState::name_devices`) only
//! cools a dial. It is written in `note_direct_link_end` (from a proved key)
//! and read in `flap_keys_for` (to choose WebRTC over direct), and nowhere
//! else: no other code may read it, so it can never become a name-to-identity
//! path (admission, addressing, authorization).

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The name of the `fn` whose body holds line `at` (nearest `fn` above it).
fn enclosing_fn(lines: &[&str], at: usize) -> String {
    for i in (0..=at).rev() {
        let t = lines[i].trim_start();
        if let Some(rest) = t
            .strip_prefix("pub(super) fn ")
            .or_else(|| t.strip_prefix("pub(crate) fn "))
            .or_else(|| t.strip_prefix("pub fn "))
            .or_else(|| t.strip_prefix("fn "))
        {
            return rest.split(['(', '<']).next().unwrap_or("").to_string();
        }
        if t.starts_with("pub struct ") || t.starts_with("struct ") {
            return "struct".into();
        }
    }
    String::new()
}

#[test]
fn only_the_flap_cooling_code_touches_the_name_hint() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for d in ["cli/src", "crates", "desktop"] {
        if root.join(d).exists() {
            rust_files(&root.join(d), &mut files);
        }
    }
    let mut bad = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel.ends_with("_tests.rs") {
            continue;
        }
        let text = tunlion_source_scan::read_to_string(&f).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") || !(l.contains(".name_devices") || l.contains("name_devices:")) {
                continue;
            }
            let ok = match rel.as_str() {
                "crates/filament-peerloop/src/conn/stall.rs" => {
                    matches!(enclosing_fn(&lines, i).as_str(), "struct" | "flap_keys_for" | "note_direct_link_end")
                }
                // The field's initial value.
                "crates/filament-peerloop/src/conn.rs" => t.starts_with("name_devices: SimHashMap::default()"),
                _ => false,
            };
            if !ok {
                bad.push(format!("{rel}:{}: {}", i + 1, t));
            }
        }
    }
    assert!(bad.is_empty(), "the name hint is read outside the flap-cooling code:\n{}", bad.join("\n"));
}
