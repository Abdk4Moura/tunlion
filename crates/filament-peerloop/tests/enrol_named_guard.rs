//! An `Enrol` the product signs always carries the device's name: the owner's
//! signed objects are the one place a device name is read from, so a nameless
//! `Enrol` leaves a device shown by its key (`key 1bec 8e21`). Old nameless
//! objects still decode (the wire field is optional); nothing new makes one.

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
fn no_production_code_builds_an_enrol_without_a_name() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for d in ["cli/src", "crates"] {
        rust_files(&root.join(d), &mut files);
    }
    let mut bad = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        if rel.ends_with("tests.rs") || rel.ends_with("_tests.rs") || rel.contains("/tests/") {
            continue;
        }
        let text = std::fs::read_to_string(&f).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        // Production code ends where the first test module starts.
        let cut = (0..lines.len())
            .find(|&i| lines[i].trim() == "#[cfg(test)]" && lines.get(i + 1).is_some_and(|l| l.contains("mod ")))
            .unwrap_or(lines.len());
        for i in 0..cut {
            let l = lines[i];
            if l.contains("Enrol {")
                && !l.contains("=>")
                && !l.contains("matches!")
                && !l.contains("if let")
                && !l.contains("..")
                && !l.trim_start().starts_with("//")
                && lines[i..(i + 4).min(lines.len())].join(" ").contains("name: None")
            {
                bad.push(format!("{rel}:{}: {}", i + 1, l.trim()));
            }
        }
    }
    assert!(bad.is_empty(), "an Enrol must carry a name:\n{}", bad.join("\n"));
}
