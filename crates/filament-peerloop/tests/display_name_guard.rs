//! A device's display name is assembled in one place: `device_name`
//! (`display_names`, `signed_over_record`, `key_member_labels`). No other
//! function defines the said-name rule or builds a name from a key as a
//! fallback; the surfaces call it.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target" || n == "tests") {
                continue;
            }
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn only_device_name_assembles_a_display_name() {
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
        if rel.ends_with("filament-peerloop/src/device_name.rs") || rel.ends_with("tests.rs") || rel.contains("/tests/") {
            continue;
        }
        let text = std::fs::read_to_string(&f).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let cut = (0..lines.len())
            .find(|&i| lines[i].trim() == "#[cfg(test)]" && lines.get(i + 1).is_some_and(|l| l.contains("mod ")))
            .unwrap_or(lines.len());
        for (i, l) in lines[..cut].iter().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") {
                continue;
            }
            let defines = ["fn usable_said", "fn key_member_labels", "fn display_names", "fn signed_over_record"]
                .iter()
                .any(|p| t.contains(p));
            // A name made from a key as the fallback of a missing name.
            let key_fallback = t.contains("unwrap_or_else(") && t.contains("for_key(") && t.contains(".key_name");
            if defines || key_fallback {
                bad.push(format!("{rel}:{}: {}", i + 1, t));
            }
        }
    }
    assert!(bad.is_empty(), "build display names with filament_peerloop::device_name:\n{}", bad.join("\n"));
}
